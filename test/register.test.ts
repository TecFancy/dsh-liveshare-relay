/**
 * Тесты страницы регистрации по приглашению: `/__liveshare/register` (§4).
 */

import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { hashToken } from "../src/store/index.js";
import { hashPassword } from "../src/auth/users.js";
import { createRelay, type Relay } from "../src/main.js";
import { loadConfig } from "../src/config/index.js";

/** Запущенный релей для HTTP-сценариев. */
interface Running {
  readonly relay: Relay;
  readonly baseUrl: string;
  readonly dir: string;
}

/**
 * Запустить релей с одним owner'ом из users.yaml.
 * @param extraEnv - дополнительные переменные окружения.
 * @returns релей, базовый URL и временный каталог.
 */
async function startRelay(extraEnv: NodeJS.ProcessEnv = {}): Promise<Running> {
  const dir = mkdtempSync(join(tmpdir(), "relay-register-"));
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
`,
    "utf8",
  );
  const env: NodeJS.ProcessEnv = {
    RELAY_SIGNING_SECRET: randomBytes(32).toString("base64url"),
    RELAY_USERS_FILE: usersFile,
    RELAY_DATABASE_PATH: join(dir, "relay.db"),
    RELAY_PORT: String(20_000 + Math.floor(Math.random() * 20_000)),
    RELAY_HOST: "127.0.0.1",
    RELAY_PUBLIC_URL: "https://relay.example.test",
  };
  Object.assign(env, extraEnv);
  const relay = createRelay(loadConfig(env));
  const { port } = await relay.listen();
  return { relay, baseUrl: `http://127.0.0.1:${String(port)}`, dir };
}

/** Параметры приглашения для сида. */
interface SeedInviteOptions {
  readonly expiresAt?: number;
  readonly revokedAt?: number;
  readonly usedAt?: number;
}

/**
 * Завести приглашение прямо в БД: выпуск через сервис проверяется в admin.test.ts,
 * здесь важно управлять сроком и состоянием.
 * @param relay - релей.
 * @param options - срок, отзыв, использование.
 * @returns `inviteId` и токен.
 */
function seedInvite(
  relay: Relay,
  options: SeedInviteOptions = {},
): { readonly inviteId: string; readonly token: string } {
  const token = `invite-token-${randomBytes(8).toString("hex")}`;
  const inviteId = `inv-${randomBytes(4).toString("hex")}`;
  const now = Date.now();
  relay.stores.invites.create({
    inviteId,
    tokenHash: hashToken(token),
    createdBy: "admin",
    createdAt: now,
    expiresAt: options.expiresAt ?? now + 3_600_000,
  });
  if (options.revokedAt !== undefined) {
    relay.stores.invites.revoke(inviteId, options.revokedAt);
  }
  if (options.usedAt !== undefined) {
    relay.stores.invites.consume(hashToken(token), options.usedAt, () => "ghost");
  }
  return { inviteId, token };
}

/** Значение поля формы: строка или список (чекбоксы ролей). */
type FormValue = string | readonly string[];

/**
 * Отправить форму регистрации.
 * @param baseUrl - базовый URL релея.
 * @param fields - поля формы.
 * @returns ответ без следования редиректам.
 */
async function postRegister(
  baseUrl: string,
  fields: Readonly<Record<string, FormValue>>,
): Promise<Response> {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(fields)) {
    if (typeof value === "string") params.append(key, value);
    else for (const item of value) params.append(key, item);
  }
  return fetch(`${baseUrl}/__liveshare/register`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: params,
    redirect: "manual",
  });
}

/** Текст нейтральной заглушки (§4.1). */
const STUB_TITLE = "This registration link is invalid or has expired";

describe("страница регистрации: проверка ссылки", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("без токена — заглушка 400 без cookie", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/register`, {
      redirect: "manual",
    });
    expect(res.status).toBe(400);
    expect(res.headers.get("set-cookie")).toBeNull();
    const body = await res.text();
    expect(body).toContain(STUB_TITLE);
    expect(body).toContain("Ask your relay administrator for a new invitation.");
  });

  it("все причины недействительности дают одну и ту же заглушку", async () => {
    const stub = await (
      await fetch(`${running.baseUrl}/__liveshare/register`, {
        redirect: "manual",
      })
    ).text();

    const expired = seedInvite(running.relay, { expiresAt: Date.now() - 1000 });
    const revoked = seedInvite(running.relay, { revokedAt: Date.now() });
    const used = seedInvite(running.relay, { usedAt: Date.now() });

    for (const token of [
      "garbage-token",
      expired.token,
      revoked.token,
      used.token,
    ]) {
      const res = await fetch(
        `${running.baseUrl}/__liveshare/register?token=${token}`,
        { redirect: "manual" },
      );
      expect(res.status).toBe(400);
      expect(res.headers.get("set-cookie")).toBeNull();
      const body = await res.text();
      // Тело не отличается от «нет токена»: по ответу нельзя понять причину.
      expect(body).toBe(stub);
    }
  });

  it("POST с мёртвой ссылкой — заглушка, даже когда форма заполнена верно", async () => {
    const res = await postRegister(running.baseUrl, {
      token: "garbage-token",
      login: "newbie",
      displayName: "New Bie",
      roles: ["viewer"],
      password: "password123",
      confirm: "password123",
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain(STUB_TITLE);
    expect(running.relay.users.find("newbie")).toBeUndefined();
  });
});

describe("страница регистрации: форма", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  /** Приглашение для одного сценария. */
  const invite = (): string => seedInvite(running.relay).token;

  it("валидный GET — форма с полями, viewer отмечен, owner нет", async () => {
    const token = invite();
    const res = await fetch(
      `${running.baseUrl}/__liveshare/register?token=${token}`,
      { redirect: "manual" },
    );
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain('name="login"');
    expect(body).toContain('name="displayName"');
    expect(body).toContain('name="password"');
    expect(body).toContain('name="confirm"');
    expect(body).toContain(`name="token" value="${token}"`);
    // viewer отмечен, owner — нет (§4.2)
    expect(body).toContain('value="viewer" checked');
    expect(body).not.toContain('value="owner" checked');
    expect(body).toContain("Use this account to sign in to a Harness host (owner)");
  });

  it("короткий пароль — 400 с формой, значения сохранены, приглашение pending", async () => {
    const { inviteId, token } = seedInvite(running.relay);
    const res = await postRegister(running.baseUrl, {
      token,
      login: "alice",
      displayName: "Alice A",
      roles: ["viewer"],
      password: "short",
      confirm: "short",
    });
    expect(res.status).toBe(400);
    const body = await res.text();
    expect(body).toContain("Password must be at least 8 characters.");
    // значения формы (кроме паролей) сохранены
    expect(body).toContain('value="alice"');
    expect(body).toContain('value="Alice A"');
    expect(body).toContain(`name="token" value="${token}"`);
    expect(body).not.toContain("short");
    // приглашение не израсходовано
    expect(
      running.relay.stores.invites.getById(inviteId)?.usedAt,
    ).toBeUndefined();
    const again = await fetch(
      `${running.baseUrl}/__liveshare/register?token=${token}`,
      { redirect: "manual" },
    );
    expect(again.status).toBe(200);
  });

  it("несовпадение паролей — 400", async () => {
    const res = await postRegister(running.baseUrl, {
      token: invite(),
      login: "alice",
      displayName: "",
      roles: ["viewer"],
      password: "password123",
      confirm: "password124",
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("Passwords do not match.");
  });

  it("пустой набор ролей — 400", async () => {
    const res = await postRegister(running.baseUrl, {
      token: invite(),
      login: "alice",
      displayName: "",
      roles: [],
      password: "password123",
      confirm: "password123",
    });
    expect(res.status).toBe(400);
    const body = await res.text();
    expect(body).toContain("Choose at least one role.");
    expect(body).not.toContain('value="viewer" checked');
  });

  it("невалидный логин — 400 с подсказкой", async () => {
    const res = await postRegister(running.baseUrl, {
      token: invite(),
      login: "bad id",
      displayName: "",
      roles: ["viewer"],
      password: "password123",
      confirm: "password123",
    });
    expect(res.status).toBe(400);
    const body = await res.text();
    expect(body).toContain(
      "Use 1–64 letters, digits, `.`, `-` or `_`, starting with a letter or digit.",
    );
  });

  it("занятый логин — 400, приглашение остаётся pending", async () => {
    const { inviteId, token } = seedInvite(running.relay);
    const res = await postRegister(running.baseUrl, {
      token,
      login: "owner1",
      displayName: "",
      roles: ["viewer"],
      password: "password123",
      confirm: "password123",
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("That username is already taken.");
    expect(
      running.relay.stores.invites.getById(inviteId)?.usedAt,
    ).toBeUndefined();
  });

  it("displayName длиннее 120 символов — 400", async () => {
    const res = await postRegister(running.baseUrl, {
      token: invite(),
      login: "alice",
      displayName: "x".repeat(121),
      roles: ["viewer"],
      password: "password123",
      confirm: "password123",
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain(
      "Display name must be at most 120 characters.",
    );
  });
});

describe("страница регистрации: активация", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  /**
   * Зарегистрировать аккаунт через форму.
   * @param login - логин.
   * @param fields - дополнительные/переопределяющие поля.
   * @returns ответ и токен приглашения.
   */
  async function register(
    login: string,
    fields: Readonly<Record<string, FormValue>> = {},
  ): Promise<{ readonly res: Response; readonly token: string }> {
    const { token } = seedInvite(running.relay);
    const res = await postRegister(running.baseUrl, {
      token,
      login,
      displayName: "",
      roles: ["viewer"],
      password: "password123",
      confirm: "password123",
      ...fields,
    });
    return { res, token };
  }

  it("успешная регистрация: 303, cookie, вход работает, ссылка одноразовая", async () => {
    const { res, token } = await register("newbie", {
      displayName: "  New Bie  ",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/__liveshare/profile?welcome=1");
    const cookieLine =
      res.headers
        .getSetCookie()
        .find((line) => line.startsWith("relay_viewer_session=")) ?? "";
    expect(cookieLine).not.toBe("");
    expect(cookieLine).toContain("HttpOnly");
    expect(cookieLine).toContain("SameSite=Lax");
    expect(cookieLine).toContain("Secure");

    const created = running.relay.users.find("newbie");
    expect(created?.subjectId).toBe("newbie");
    expect(created?.displayName).toBe("New Bie");
    expect(created?.roles).toEqual(["viewer"]);

    // вход новым логином и паролем работает
    const login = await fetch(`${running.baseUrl}/__liveshare/viewer-login`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        user: "newbie",
        password: "password123",
        returnTo: "/",
      }),
      redirect: "manual",
    });
    expect(login.status).toBe(302);
    expect(login.headers.get("set-cookie") ?? "").toContain(
      "relay_viewer_session=",
    );

    const audit = running.relay.stores.audit
      .listRecent(50)
      .find((event) => event["event"] === "user.register.completed");
    expect(audit?.["actor_key"]).toBe("relay:default:newbie");
    expect(audit?.["detail"]).toBe(
      "user=newbie roles=viewer method=password",
    );

    // повторная отправка и повторный GET — заглушка
    const again = await postRegister(running.baseUrl, {
      token,
      login: "newbie2",
      displayName: "",
      roles: ["viewer"],
      password: "password123",
      confirm: "password123",
    });
    expect(again.status).toBe(400);
    expect(await again.text()).toContain(STUB_TITLE);
    const page = await fetch(
      `${running.baseUrl}/__liveshare/register?token=${token}`,
      { redirect: "manual" },
    );
    expect(page.status).toBe(400);
  });

  it("displayName по умолчанию равен логину", async () => {
    const { res } = await register("bare");
    expect(res.status).toBe(303);
    expect(running.relay.users.find("bare")?.displayName).toBe("bare");
  });

  it("роли из чекбоксов: viewer + owner даёт ['owner','viewer']", async () => {
    const { res } = await register("both", { roles: ["viewer", "owner"] });
    expect(res.status).toBe(303);
    const created = running.relay.users.find("both");
    expect(created?.roles).toEqual(["owner", "viewer"]);
    expect(created?.subjectId).toBe("both");
  });

  it("роль только owner — рабочая комбинация", async () => {
    const { res } = await register("solo", { roles: ["owner"] });
    expect(res.status).toBe(303);
    const created = running.relay.users.find("solo");
    expect(created?.roles).toEqual(["owner"]);
    expect(running.relay.users.capabilitiesOf("solo").canAuthorizeHost).toBe(
      true,
    );
  });

  it("admin/banned/watch-only через форму не выдаются", async () => {
    const { res } = await register("sneaky", {
      roles: ["viewer", "admin", "banned", "watch-only"],
    });
    expect(res.status).toBe(303);
    expect(running.relay.users.find("sneaky")?.roles).toEqual(["viewer"]);
  });

  it("две одновременные отправки с одним токеном — ровно один успех", async () => {
    const { token } = seedInvite(running.relay);
    const attempt = (login: string): Promise<Response> =>
      postRegister(running.baseUrl, {
        token,
        login,
        displayName: "",
        roles: ["viewer"],
        password: "password123",
        confirm: "password123",
      });
    const responses = await Promise.all([attempt("racer1"), attempt("racer2")]);
    const statuses = responses.map((res) => res.status).sort();
    expect(statuses).toEqual([303, 400]);
    const created = ["racer1", "racer2"].filter(
      (login) => running.relay.users.find(login) !== undefined,
    );
    expect(created).toHaveLength(1);
  });

  it("после активации owner видит баннер и блок настройки DSH", async () => {
    const { res } = await register("owner2", { roles: ["owner"] });
    expect(res.status).toBe(303);
    const location = res.headers.get("location") ?? "";
    const cookie = (
      res.headers
        .getSetCookie()
        .find((line) => line.startsWith("relay_viewer_session=")) ?? ""
    ).split(";")[0];
    const page = await fetch(`${running.baseUrl}${location}`, {
      headers: { cookie: cookie ?? "" },
      redirect: "manual",
    });
    expect(page.status).toBe(200);
    const body = await page.text();
    expect(body).toContain("Account created");
    expect(body).toContain("Connect your DSH");
    expect(body).toContain("ownerIdentitySubject: owner2");
  });
});
