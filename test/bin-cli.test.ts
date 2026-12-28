/**
 * Смоук CLI-бинарника `bin/relay.js`.
 *
 * Проверяет, что позиционные команды (`share …`, `user …`) уходят в локальный CLI,
 * а не запускают сервер. Требует собранный `lib/` (`npm run build`); пока его нет,
 * блок пропускается — `lib/` в `.gitignore`.
 */

import { describe, expect, it, beforeAll, afterAll } from "vitest";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { openStores } from "../src/store/index.js";

const repoRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const binEntry = join(repoRoot, "bin", "relay.js");
const compiledCli = join(repoRoot, "lib", "cli", "index.js");

/** Окружение без обязательного для сервера signing secret: сервер бы упал на конфиге. */
function cliEnv(dbPath: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    RELAY_DATABASE_PATH: dbPath,
  };
  delete env["RELAY_SIGNING_SECRET"];
  delete env["RELAY_USERS_FILE"];
  return env;
}

function runBin(
  args: readonly string[],
  dbPath: string,
): ReturnType<typeof spawnSync> {
  return spawnSync(process.execPath, [binEntry, ...args], {
    cwd: repoRoot,
    env: cliEnv(dbPath),
    encoding: "utf8",
    timeout: 10_000,
  });
}

describe.skipIf(!existsSync(compiledCli))("bin/relay.js CLI dispatch", () => {
  let dir: string;
  let dbPath: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "relay-bin-"));
    dbPath = join(dir, "relay.db");
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("share show-policy уходит в CLI, а не в сервер (share-not-found, код 1)", () => {
    const res = runBin(["share", "show-policy", "nope"], dbPath);
    expect(res.error).toBeUndefined();
    expect(res.status).toBe(1);
    expect(String(res.stderr)).toContain("error: share-not-found");
    expect(String(res.stderr)).not.toContain("configuration error");
  });

  it("share set-policy и show-policy работают на существующем шаре", () => {
    const stores = openStores(dbPath);
    try {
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
    } finally {
      stores.db.close();
    }

    const set = runBin(["share", "set-policy", "share-1", "watch-only"], dbPath);
    expect(set.status).toBe(0);
    expect(String(set.stdout)).toContain("policy=watch-only");

    const show = runBin(["share", "show-policy", "share-1"], dbPath);
    expect(show.status).toBe(0);
    expect(String(show.stdout)).toContain("policy=watch-only");
    expect(String(show.stdout)).toContain("accessVersion=");
  });

  it("--help перечисляет группу share", () => {
    const res = runBin(["--help"], dbPath);
    expect(res.status).toBe(0);
    expect(String(res.stdout)).toContain("share set-policy");
    expect(String(res.stdout)).toContain("share show-policy");
  });

  it("неизвестная команда даёт usage и код 2, а не стартует сервер", () => {
    const res = runBin(["bogus"], dbPath);
    expect(res.status).toBe(2);
    expect(String(res.stderr)).toContain("relay share show-policy");
    expect(String(res.stderr)).not.toContain("configuration error");
  });

  it("--version печатает версию и выходит с кодом 0", () => {
    const res = runBin(["--version"], dbPath);
    expect(res.status).toBe(0);
    expect(String(res.stdout).trim()).toMatch(/^\d+\.\d+\.\d+/u);
  });

  it("hash-password печатает scrypt-хеш и выходит с кодом 0", () => {
    const res = runBin(["hash-password", "secret-password"], dbPath);
    expect(res.status).toBe(0);
    expect(String(res.stdout).trim()).toMatch(/^scrypt\$[^$]+\$[^$]+$/u);
  });

  it("hash-password без пароля — usage и код 2", () => {
    const res = runBin(["hash-password"], dbPath);
    expect(res.status).toBe(2);
    expect(String(res.stderr)).toContain("hash-password <password>");
  });
});
