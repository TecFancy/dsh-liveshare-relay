/**
 * Тесты CLI управления пользователями и bootstrap-импорта из YAML.
 */

import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hashToken, openStores, type Stores } from "../src/store/index.js";
import { runUserCommand } from "../src/cli/user.js";
import { runShareCommand } from "../src/cli/share.js";
import { runCli } from "../src/cli/index.js";
import { bootstrapUsersFromYaml, type ImportLogger } from "../src/auth/import.js";
import { DEFAULT_INVITE_TTL_MS } from "../src/admin/invites.js";
import { UsersFileError } from "../src/auth/users.js";
import type { LogContext } from "../src/log/index.js";

/** Результат перехваченной CLI-команды. */
interface Captured {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Перехватить stdout/stderr на время выполнения команды. */
async function capture(run: () => Promise<number>): Promise<Captured> {
  const originalOut = process.stdout.write;
  const originalErr = process.stderr.write;
  let stdout = "";
  let stderr = "";
  process.stdout.write = ((chunk: unknown): boolean => {
    stdout += String(chunk);
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: unknown): boolean => {
    stderr += String(chunk);
    return true;
  }) as typeof process.stderr.write;
  try {
    const code = await run();
    return { code, stdout, stderr };
  } finally {
    process.stdout.write = originalOut;
    process.stderr.write = originalErr;
  }
}

/** Выполнить с подменённой переменной окружения (`undefined` — удалить её). */
async function withEnv<T>(
  name: string,
  value: string | undefined,
  run: () => Promise<T>,
): Promise<T> {
  const previous = process.env[name];
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
  try {
    return await run();
  } finally {
    if (previous === undefined) delete process.env[name];
    else process.env[name] = previous;
  }
}

/** Записать users.yaml во временный каталог и выполнить сценарий с его путём. */
async function withUsersFile<T>(
  content: string,
  run: (path: string) => Promise<T>,
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "relay-users-"));
  try {
    const path = join(dir, "users.yaml");
    writeFileSync(path, content, "utf8");
    return await run(path);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Запись логов импорта (для проверки событий `users.import.*`). */
interface LogEvent {
  readonly level: "info" | "warn";
  readonly event: string;
  readonly message: string | undefined;
  readonly detail: Readonly<Record<string, unknown>> | undefined;
}

/** Логгер-заглушка, складывающий события в массив. */
function recordingLogger(): { logger: ImportLogger; events: LogEvent[] } {
  const events: LogEvent[] = [];
  const push =
    (level: "info" | "warn") =>
    (event: string, message?: string, context?: LogContext): void => {
      events.push({ level, event, message, detail: context?.detail });
    };
  return { logger: { info: push("info"), warn: push("warn") }, events };
}

/** YAML с одним пользователем: удобно для тестов слияния. */
function usersYaml(
  entries: readonly { userId: string; subjectId?: string; roles?: readonly string[] }[],
): string {
  const lines = ["users:"];
  for (const entry of entries) {
    lines.push(`  ${entry.userId}:`);
    if (entry.subjectId !== undefined) {
      lines.push(`    subjectId: ${entry.subjectId}`);
    }
    lines.push("    password: scrypt$c2FsdA$aGFzaA");
    lines.push("    roles:");
    for (const role of entry.roles ?? ["viewer"]) lines.push(`      - ${role}`);
  }
  return `${lines.join("\n")}\n`;
}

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

describe("runUserCommand: мягкое удаление, restore и purge", () => {
  let stores: Stores;

  beforeEach(() => {
    stores = openStores(":memory:");
  });

  afterEach(() => {
    stores.db.close();
  });

  it("remove мягко удаляет: строка, роль и subjectId видны в list --deleted", async () => {
    await runUserCommand(
      "add",
      ["owner1", "--password", "password123", "--role", "owner"],
      stores,
    );
    await runUserCommand(
      "add",
      ["bob", "--password", "password123", "--role", "viewer"],
      stores,
    );

    const removed = await capture(() =>
      runUserCommand("remove", ["bob"], stores),
    );
    expect(removed.code).toBe(0);
    expect(removed.stdout).toContain("removed bob");
    expect(stores.users.get("bob")).toBeUndefined();

    const row = stores.users.find("bob");
    expect(row?.deletedAt).toBeTypeOf("number");
    expect(row?.roles).toEqual(["viewer"]);
    expect(row?.subjectId).toBe("bob");

    const active = await capture(() => runUserCommand("list", [], stores));
    expect(active.stdout).not.toContain("bob");
    const deleted = await capture(() =>
      runUserCommand("list", ["--deleted"], stores),
    );
    expect(deleted.stdout).toContain("bob\tbob\tdeleted\tviewer\tbob");
  });

  it("restore возвращает удалённого пользователя и идемпотентен", async () => {
    await runUserCommand(
      "add",
      ["owner1", "--password", "password123", "--role", "owner"],
      stores,
    );
    await runUserCommand(
      "add",
      ["bob", "--password", "password123", "--role", "viewer"],
      stores,
    );
    await runUserCommand("remove", ["bob"], stores);

    const restored = await capture(() =>
      runUserCommand("restore", ["bob"], stores),
    );
    expect(restored.code).toBe(0);
    expect(restored.stdout).toContain("restored bob");
    expect(stores.users.get("bob")?.roles).toEqual(["viewer"]);
    expect(stores.users.find("bob")?.deletedAt).toBeUndefined();

    // активный пользователь — не ошибка
    const again = await capture(() =>
      runUserCommand("restore", ["bob"], stores),
    );
    expect(again.code).toBe(0);

    const missing = await capture(() =>
      runUserCommand("restore", ["ghost"], stores),
    );
    expect(missing.code).toBe(1);
    expect(missing.stderr).toContain("user-not-found");
  });

  it("purge требует --force и стирает строку", async () => {
    await runUserCommand(
      "add",
      ["owner1", "--password", "password123", "--role", "owner"],
      stores,
    );
    await runUserCommand(
      "add",
      ["bob", "--password", "password123", "--role", "viewer"],
      stores,
    );
    await runUserCommand("remove", ["bob"], stores);

    const refused = await capture(() =>
      runUserCommand("purge", ["bob"], stores),
    );
    expect(refused.code).toBe(1);
    expect(refused.stderr).toContain("--force");
    expect(stores.users.find("bob")).toBeDefined();

    const purged = await capture(() =>
      runUserCommand("purge", ["bob", "--force"], stores),
    );
    expect(purged.code).toBe(0);
    expect(purged.stdout).toContain("purged bob");
    expect(stores.users.find("bob")).toBeUndefined();
  });

  it("purge последнего owner отклоняется guard-ом", async () => {
    await runUserCommand(
      "add",
      ["owner1", "--password", "password123", "--role", "owner"],
      stores,
    );
    const outcome = await capture(() =>
      runUserCommand("purge", ["owner1", "--force"], stores),
    );
    expect(outcome.code).toBe(1);
    expect(outcome.stderr).toContain("last-owner");
    expect(stores.users.find("owner1")).toBeDefined();
  });
});

describe("runUserCommand: приглашения", () => {
  const BASE_URL = "https://relay.example.test";
  let stores: Stores;

  /** Выполнить команду с заданным `RELAY_PUBLIC_URL` и дефолтным TTL. */
  async function runWithEnv(
    publicUrl: string | undefined,
    command: string,
    args: readonly string[] = [],
  ): Promise<Captured> {
    return await withEnv("RELAY_PUBLIC_URL", publicUrl, () =>
      withEnv("RELAY_INVITE_TTL_MS", undefined, () =>
        capture(() => runUserCommand(command, args, stores)),
      ),
    );
  }

  beforeEach(() => {
    stores = openStores(":memory:");
  });

  afterEach(() => {
    stores.db.close();
  });

  it("invite без RELAY_PUBLIC_URL — ошибка с подсказкой", async () => {
    const result = await runWithEnv(undefined, "invite");
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("public-url-not-configured");
    expect(result.stderr).toContain(
      "Set RELAY_PUBLIC_URL to issue invite links",
    );
    expect(stores.invites.list()).toHaveLength(0);
  });

  it("invite печатает inviteId, expiresAt и URL, в БД только хеш токена", async () => {
    const result = await runWithEnv(BASE_URL, "invite");
    expect(result.code).toBe(0);
    expect(result.stderr).toBe("");
    const lines = result.stdout.trim().split("\n");
    expect(lines).toHaveLength(3);

    const [idLine, expiresLine, url] = lines;
    if (idLine === undefined || expiresLine === undefined || url === undefined) {
      throw new Error("unexpected invite output");
    }
    expect(idLine).toMatch(/^invite [A-Za-z0-9_-]+$/u);
    expect(expiresLine).toContain("(7d)");
    const inviteId = idLine.slice("invite ".length);
    expect(url).toMatch(
      /^https:\/\/relay\.example\.test\/__liveshare\/register\?token=[A-Za-z0-9_-]+$/u,
    );

    const record = stores.invites.getById(inviteId);
    if (record === undefined) throw new Error("invite record is missing");
    const token = url.split("token=")[1] ?? "";
    expect(token).not.toBe("");
    // в БД лежит только хеш: по токену из ссылки приглашение находится
    expect(stores.invites.getByTokenHash(hashToken(token))?.inviteId).toBe(
      inviteId,
    );
    expect(record.createdBy).toBe("cli");
    expect(record.expiresAt - record.createdAt).toBe(DEFAULT_INVITE_TTL_MS);
    expect(expiresLine).toContain(
      new Date(record.expiresAt).toISOString().slice(0, 19),
    );
  });

  it("invite --ttl задаёт срок, вне диапазона — invalid-ttl", async () => {
    const oneHour = await runWithEnv(BASE_URL, "invite", ["--ttl", "1h"]);
    expect(oneHour.code).toBe(0);
    const oneHourRecord = stores.invites.list()[0];
    expect(
      (oneHourRecord?.expiresAt ?? 0) - (oneHourRecord?.createdAt ?? 0),
    ).toBe(3_600_000);

    const maxTtl = await runWithEnv(BASE_URL, "invite", ["--ttl", "365d"]);
    expect(maxTtl.code).toBe(0);

    // 30m разбирается `parseDuration`, но вне диапазона 1 ч…365 сут
    const halfHour = await runWithEnv(BASE_URL, "invite", ["--ttl", "30m"]);
    expect(halfHour.code).toBe(1);
    expect(halfHour.stderr).toContain("invalid-ttl");

    const tooShort = await runWithEnv(BASE_URL, "invite", ["--ttl", "59m"]);
    expect(tooShort.code).toBe(1);
    expect(tooShort.stderr).toContain("invalid-ttl");

    const tooLong = await runWithEnv(BASE_URL, "invite", ["--ttl", "366d"]);
    expect(tooLong.code).toBe(1);
    expect(tooLong.stderr).toContain("invalid-ttl");

    const bogus = await runWithEnv(BASE_URL, "invite", ["--ttl", "bogus"]);
    expect(bogus.code).toBe(2);
    expect(bogus.stderr).toContain("invalid --ttl");
  });

  it("invites показывает статус и usedBy, invite-revoke отзывает pending", async () => {
    const empty = await runWithEnv(BASE_URL, "invites");
    expect(empty.code).toBe(0);
    expect(empty.stdout).toContain("no invites");

    const issued = await runWithEnv(BASE_URL, "invite");
    const inviteId =
      issued.stdout.trim().split("\n")[0]?.slice("invite ".length) ?? "";
    expect(inviteId).not.toBe("");

    const listed = await runWithEnv(BASE_URL, "invites");
    expect(listed.code).toBe(0);
    const row = listed.stdout.trim().split("\n")[0] ?? "";
    expect(row.startsWith(inviteId)).toBe(true);
    expect(row).toContain("\tpending\t-");

    const revoked = await runWithEnv(BASE_URL, "invite-revoke", [inviteId]);
    expect(revoked.code).toBe(0);
    expect(revoked.stdout).toContain(`revoked ${inviteId}`);
    expect(stores.invites.getById(inviteId)?.revokedAt).toBeTypeOf("number");

    const afterList = await runWithEnv(BASE_URL, "invites");
    expect(afterList.stdout).toContain("\trevoked\t-");

    // повторный отзыв идемпотентен
    const again = await runWithEnv(BASE_URL, "invite-revoke", [inviteId]);
    expect(again.code).toBe(0);
    expect(again.stdout).toContain(`not revoked: ${inviteId}`);

    const missing = await runWithEnv(BASE_URL, "invite-revoke", ["nope"]);
    expect(missing.code).toBe(1);
    expect(missing.stderr).toContain("invite-not-found");
  });
});

describe("runUserCommand: роли, пароли и импорт", () => {
  let stores: Stores;

  beforeEach(() => {
    stores = openStores(":memory:");
  });

  afterEach(() => {
    stores.db.close();
  });

  it("add --no-password создаёт аккаунт без пароля", async () => {
    const result = await capture(() =>
      runUserCommand(
        "add",
        ["dave", "--no-password", "--role", "viewer"],
        stores,
      ),
    );
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("no password set");
    expect(stores.users.get("dave")?.passwordHash).toBeUndefined();
  });

  it("add отвергает --password вместе с --no-password", async () => {
    const result = await capture(() =>
      runUserCommand(
        "add",
        ["dave", "--password", "password123", "--no-password"],
        stores,
      ),
    );
    expect(result.code).toBe(2);
    expect(stores.users.get("dave")).toBeUndefined();
  });

  it("add с --role watch-only печатает предупреждение", async () => {
    const result = await capture(() =>
      runUserCommand(
        "add",
        ["wanda", "--password", "password123", "--role", "watch-only"],
        stores,
      ),
    );
    expect(result.code).toBe(0);
    expect(result.stderr).toContain(
      "watch-only is deprecated; prefer per-share policy",
    );
    expect(stores.users.get("wanda")?.roles).toEqual(["watch-only"]);
  });

  it("обычный набор ролей не даёт предупреждения", async () => {
    const result = await capture(() =>
      runUserCommand(
        "add",
        ["alice", "--password", "password123", "--role", "viewer"],
        stores,
      ),
    );
    expect(result.stderr).toBe("");
  });

  it("set-role предупреждает о watch-only, снятие — нет", async () => {
    await runUserCommand(
      "add",
      ["bob", "--password", "password123", "--role", "viewer"],
      stores,
    );
    const added = await capture(() =>
      runUserCommand("set-role", ["bob", "--role", "watch-only"], stores),
    );
    expect(added.code).toBe(0);
    expect(added.stderr).toContain("watch-only is deprecated");

    const removed = await capture(() =>
      runUserCommand(
        "set-role",
        ["bob", "--role", "watch-only", "--remove"],
        stores,
      ),
    );
    expect(removed.code).toBe(0);
    expect(removed.stderr).toBe("");
    expect(stores.users.get("bob")?.roles).toEqual(["viewer"]);
  });

  it("import печатает imported/skipped и пропускает невалидные записи", async () => {
    await runUserCommand(
      "add",
      ["owner1", "--password", "password123", "--role", "owner"],
      stores,
    );
    await withUsersFile(
      usersYaml([{ userId: "bob" }, { userId: "bad:id" }]),
      async (path) => {
        const first = await capture(() =>
          runUserCommand("import", [path], stores),
        );
        expect(first.code).toBe(0);
        expect(first.stdout).toContain("imported 1, skipped 1");
        expect(first.stderr).toContain("invalid user id");
        expect(stores.users.get("bob")).toBeDefined();

        // повторный импорт: bob уже есть, bad:id по-прежнему невалиден
        const second = await capture(() =>
          runUserCommand("import", [path], stores),
        );
        expect(second.code).toBe(0);
        expect(second.stdout).toContain("imported 0, skipped 2");
      },
    );
  });

  it("import невалидного файла в пустую таблицу возвращает ошибку", async () => {
    await withUsersFile("bogus: 1\n", async (path) => {
      const result = await capture(() =>
        runUserCommand("import", [path], stores),
      );
      expect(result.code).toBe(1);
      expect(result.stderr).toContain("unexpected top-level key");
      expect(stores.users.list()).toHaveLength(0);
    });
  });

  it("export выгружает активных с паролем и пропускает аккаунты без него", async () => {
    await runUserCommand(
      "add",
      ["alice", "--password", "password123", "--role", "owner"],
      stores,
    );
    await runUserCommand(
      "add",
      ["dave", "--no-password", "--role", "viewer"],
      stores,
    );
    const dir = mkdtempSync(join(tmpdir(), "relay-export-"));
    try {
      const path = join(dir, "users.yaml");
      const result = await capture(() =>
        runUserCommand("export", [path], stores),
      );
      expect(result.code).toBe(0);
      expect(result.stdout).toContain("exported 1 user(s)");
      expect(result.stderr).toContain(
        "1 user(s) without a local password were skipped",
      );
      const text = readFileSync(path, "utf8");
      expect(text).toContain("alice:");
      expect(text).not.toContain("dave");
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

  it("доливает нового пользователя в непустую таблицу, не перетирая существующих", async () => {
    await runUserCommand(
      "add",
      ["alice", "--password", "password123", "--role", "owner"],
      stores,
    );
    await withUsersFile(
      usersYaml([
        { userId: "alice", roles: ["viewer"] },
        { userId: "bob", subjectId: "bob-sub", roles: ["viewer"] },
      ]),
      async (path) => {
        expect(bootstrapUsersFromYaml(stores.users, path, 0)).toBe(1);
        // существующая запись не перетирается файлом
        expect(stores.users.get("alice")?.roles).toEqual(["owner"]);
        expect(stores.users.get("bob")?.subjectId).toBe("bob-sub");
        // повторный запуск: всё уже есть
        expect(bootstrapUsersFromYaml(stores.users, path, 0)).toBe(0);
      },
    );
  });

  it("не импортирует мягко удалённого пользователя", async () => {
    await runUserCommand(
      "add",
      ["alice", "--password", "password123", "--role", "owner"],
      stores,
    );
    await runUserCommand(
      "add",
      ["bob", "--password", "password123", "--role", "viewer"],
      stores,
    );
    await runUserCommand("remove", ["bob"], stores);
    await withUsersFile(usersYaml([{ userId: "bob" }]), async (path) => {
      expect(bootstrapUsersFromYaml(stores.users, path, 0)).toBe(0);
      expect(stores.users.find("bob")?.deletedAt).toBeTypeOf("number");
      expect(stores.users.get("bob")).toBeUndefined();
    });
  });

  it("дубликат subject_id в файле: при непустой таблице — предупреждение и пропуск", async () => {
    await runUserCommand(
      "add",
      ["alice", "--password", "password123", "--role", "owner"],
      stores,
    );
    const { logger, events } = recordingLogger();
    await withUsersFile(
      usersYaml([
        { userId: "bob", subjectId: "shared" },
        { userId: "carol", subjectId: "shared" },
      ]),
      async (path) => {
        expect(bootstrapUsersFromYaml(stores.users, path, 0, logger)).toBe(1);
      },
    );
    expect(stores.users.get("bob")).toBeDefined();
    expect(stores.users.get("carol")).toBeUndefined();

    const skipped = events.find(
      (event) => event.event === "users.import.skipped",
    );
    expect(skipped?.level).toBe("warn");
    expect(skipped?.detail?.["reason"]).toBe("duplicate-subject");
    expect(skipped?.detail?.["userId"]).toBe("carol");
    expect(skipped?.detail?.["ownerId"]).toBe("bob");
    const imported = events.find((event) => event.event === "users.imported");
    expect(imported?.detail?.["added"]).toBe(1);
    expect(imported?.detail?.["skipped"]).toBe(1);
  });

  it("дубликат subject_id в файле при пустой таблице — UsersFileError", async () => {
    await withUsersFile(
      usersYaml([
        { userId: "bob", subjectId: "shared" },
        { userId: "carol", subjectId: "shared" },
      ]),
      async (path) => {
        expect(() => bootstrapUsersFromYaml(stores.users, path, 0)).toThrow(
          UsersFileError,
        );
      },
    );
    expect(stores.users.list()).toHaveLength(0);
  });

  it("subject_id, занятый существующим пользователем, пропускается с предупреждением", async () => {
    await runUserCommand(
      "add",
      ["alice", "--password", "password123", "--role", "owner"],
      stores,
    );
    const { logger, events } = recordingLogger();
    await withUsersFile(usersYaml([{ userId: "bob", subjectId: "alice" }]), async (path) => {
      expect(bootstrapUsersFromYaml(stores.users, path, 0, logger)).toBe(0);
    });
    expect(stores.users.find("bob")).toBeUndefined();

    const skipped = events.find(
      (event) => event.event === "users.import.skipped",
    );
    expect(skipped?.detail?.["reason"]).toBe("duplicate-subject");
    expect(skipped?.detail?.["subjectId"]).toBe("alice");
    expect(skipped?.detail?.["ownerId"]).toBe("alice");
    const imported = events.find((event) => event.event === "users.imported");
    expect(imported?.detail?.["added"]).toBe(0);
    expect(imported?.detail?.["skipped"]).toBe(1);
  });

  it("невалидный файл при непустой таблице — предупреждение, старт не падает", async () => {
    await runUserCommand(
      "add",
      ["alice", "--password", "password123", "--role", "owner"],
      stores,
    );
    const { logger, events } = recordingLogger();
    await withUsersFile(
      "users:\n  bob:\n    password: scrypt$c2FsdA$aGFzaA\n    bogus: 1\n    roles:\n      - viewer\n",
      async (path) => {
        expect(bootstrapUsersFromYaml(stores.users, path, 0, logger)).toBe(0);
      },
    );
    const failed = events.find((event) => event.event === "users.import.failed");
    expect(failed?.level).toBe("warn");
    expect(failed?.detail?.["path"]).toBeTypeOf("string");
    expect(stores.users.find("bob")).toBeUndefined();
  });

  it("невалидный файл при пустой таблице роняет старт", async () => {
    await withUsersFile(
      "users:\n  bob:\n    password: scrypt$c2FsdA$aGFzaA\n    bogus: 1\n    roles:\n      - viewer\n",
      async (path) => {
        expect(() => bootstrapUsersFromYaml(stores.users, path, 0)).toThrow(
          UsersFileError,
        );
      },
    );
  });

  it("невалидный идентификатор в файле при пустой таблице роняет старт", async () => {
    await withUsersFile(usersYaml([{ userId: "bad:id" }]), async (path) => {
      expect(() => bootstrapUsersFromYaml(stores.users, path, 0)).toThrow(
        /invalid user id/u,
      );
    });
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

describe("runCli (группа share)", () => {
  it("show-policy и set-policy работают через RELAY_DATABASE_PATH", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-cli-share-"));
    const dbPath = join(dir, "relay.db");
    const prev = process.env["RELAY_DATABASE_PATH"];
    try {
      const seed = openStores(dbPath);
      try {
        seed.owners.upsert({
          ownerId: "owner-1",
          subjectId: "sub-1",
          displayName: "Owner",
          providerId: "relay",
          tenantId: "default",
        });
        seed.shares.create({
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
      } finally {
        seed.db.close();
      }
      process.env["RELAY_DATABASE_PATH"] = dbPath;

      expect(await runCli(["share", "show-policy", "share-1"])).toBe(0);
      expect(await runCli(["share", "set-policy", "share-1", "watch-only"])).toBe(
        0,
      );

      const check = openStores(dbPath);
      try {
        expect(check.shares.get("share-1")?.policy).toBe("watch-only");
      } finally {
        check.db.close();
      }
      expect(await runCli(["share", "show-policy", "share-1"])).toBe(0);
    } finally {
      if (prev === undefined) delete process.env["RELAY_DATABASE_PATH"];
      else process.env["RELAY_DATABASE_PATH"] = prev;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("неизвестная группа — код 2 и usage в stderr (без открытия БД)", async () => {
    const original = process.stderr.write;
    let written = "";
    process.stderr.write = ((chunk: unknown): boolean => {
      written += String(chunk);
      return true;
    }) as typeof process.stderr.write;
    try {
      expect(await runCli(["bogus"])).toBe(2);
    } finally {
      process.stderr.write = original;
    }
    expect(written).toContain("relay share show-policy");
  });
});
