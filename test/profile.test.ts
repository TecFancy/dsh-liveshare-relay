/**
 * Тесты страницы самообслуживания `/__liveshare/profile` (§6).
 */

import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { COOKIE_NAMES, type SessionScope } from "../src/auth/session.js";
import { hashPassword } from "../src/auth/users.js";
import { createRelay, type Relay } from "../src/main.js";
import { loadConfig } from "../src/config/index.js";

const PASSWORD = "user-password-123";

/** Запущенный релей для HTTP-сценариев. */
interface Running {
  readonly relay: Relay;
  readonly baseUrl: string;
  readonly dir: string;
}

/**
 * Запустить релей с набором пользователей из users.yaml.
 * @returns релей, базовый URL и временный каталог.
 */
async function startRelay(): Promise<Running> {
  const dir = mkdtempSync(join(tmpdir(), "relay-profile-"));
  const usersFile = join(dir, "users.yaml");
  const hash = await hashPassword(PASSWORD);
  const lines: string[] = ["users:"];
  const entries: readonly {
    readonly id: string;
    readonly roles: readonly string[];
  }[] = [
    { id: "owner1", roles: ["owner"] },
    { id: "viewer1", roles: ["viewer"] },
    { id: "watch1", roles: ["viewer", "watch-only"] },
    { id: "mixed1", roles: ["viewer", "admin"] },
  ];
  for (const entry of entries) {
    lines.push(`  ${entry.id}:`);
    lines.push(`    subjectId: ${entry.id}`);
    lines.push(`    displayName: ${entry.id} display`);
    lines.push(`    password: ${hash}`);
    lines.push("    roles:");
    for (const role of entry.roles) lines.push(`      - ${role}`);
  }
  writeFileSync(usersFile, `${lines.join("\n")}\n`, "utf8");
  const env: NodeJS.ProcessEnv = {
    RELAY_SIGNING_SECRET: randomBytes(32).toString("base64url"),
    RELAY_USERS_FILE: usersFile,
    RELAY_DATABASE_PATH: join(dir, "relay.db"),
    RELAY_PORT: String(20_000 + Math.floor(Math.random() * 20_000)),
    RELAY_HOST: "127.0.0.1",
    RELAY_PUBLIC_URL: "https://relay.example.test",
  };
  const relay = createRelay(loadConfig(env));
  const { port } = await relay.listen();
  return { relay, baseUrl: `http://127.0.0.1:${String(port)}`, dir };
}

/** Значение поля формы: строка или список (чекбоксы ролей). */
type FormValue = string | readonly string[];

/** Сеанс, выданный напрямую в БД: cookie и CSRF-токен. */
interface TestSession {
  readonly cookie: string;
  readonly csrf: string;
}

/**
 * Выпустить сеанс пользователю в указанной области.
 * @param relay - релей.
 * @param userId - пользователь.
 * @param scope - область сеанса.
 * @returns cookie и CSRF-токен.
 */
function sessionFor(
  relay: Relay,
  userId: string,
  scope: SessionScope = "viewer",
): TestSession {
  const issued = relay.sessions.issue(userId, scope, Date.now());
  return {
    cookie: `${COOKIE_NAMES[scope]}=${issued.token}`,
    csrf: issued.csrfToken,
  };
}

/**
 * Отправить форму профиля.
 * @param baseUrl - базовый URL релея.
 * @param cookie - cookie сеанса (может быть пустой).
 * @param fields - поля формы.
 * @returns ответ без следования редиректам.
 */
async function postProfile(
  baseUrl: string,
  cookie: string,
  fields: Readonly<Record<string, FormValue>>,
): Promise<Response> {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(fields)) {
    if (typeof value === "string") params.append(key, value);
    else for (const item of value) params.append(key, item);
  }
  return fetch(`${baseUrl}/__liveshare/profile`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...(cookie === "" ? {} : { cookie }),
    },
    body: params,
    redirect: "manual",
  });
}

/**
 * Последние события аудита релея.
 * @param relay - релей.
 * @returns строки аудита (новые сверху).
 */
function recentAudit(relay: Relay): Record<string, unknown>[] {
  return relay.stores.audit.listRecent(50);
}

/** Куда уходит посетитель без валидного сеанса. */
const LOGIN_URL = "/__liveshare/viewer-login?returnTo=%2F__liveshare%2Fprofile";

describe("профиль: доступ", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("аноним получает 303 на вход, три cookie очищаются", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      redirect: "manual",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(LOGIN_URL);
    const cleared = res.headers
      .getSetCookie()
      .map((line) => line.split("=")[0]);
    expect(new Set(cleared)).toEqual(
      new Set([COOKIE_NAMES.admin, COOKIE_NAMES.owner, COOKIE_NAMES.viewer]),
    );
    for (const line of res.headers.getSetCookie()) {
      expect(line).toContain("Max-Age=0");
    }
  });

  it("битая cookie — тот же 303 с очисткой", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: "relay_viewer_session=garbage" },
      redirect: "manual",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(LOGIN_URL);
    expect(res.headers.getSetCookie().length).toBe(3);
  });

  it("disabled и banned — 403 без форм", async () => {
    const now = Date.now();
    running.relay.stores.users.create({
      userId: "disabled1",
      subjectId: "disabled1",
      displayName: "Disabled",
      passwordHash: undefined,
      roles: ["viewer"],
      disabled: true,
      now,
    });
    running.relay.stores.users.create({
      userId: "banned1",
      subjectId: "banned1",
      displayName: "Banned",
      passwordHash: undefined,
      roles: ["banned"],
      now,
    });

    for (const userId of ["disabled1", "banned1"]) {
      const session = sessionFor(running.relay, userId);
      const res = await fetch(`${running.baseUrl}/__liveshare/profile`, {
        headers: { cookie: session.cookie },
        redirect: "manual",
      });
      expect(res.status).toBe(403);
      const body = await res.text();
      expect(body).toContain("This account cannot sign in");
      expect(body).not.toContain("<form");
    }
  });

  it("валидный сеанс любой области открывает свой профиль", async () => {
    const cases = [
      ["viewer1", "viewer"],
      ["owner1", "owner"],
      ["mixed1", "admin"],
    ] as const;
    for (const [userId, scope] of cases) {
      const session = sessionFor(running.relay, userId, scope);
      const res = await fetch(`${running.baseUrl}/__liveshare/profile`, {
        headers: { cookie: session.cookie },
        redirect: "manual",
      });
      expect(res.status).toBe(200);
      const body = await res.text();
      expect(body).toContain(`${userId} display`);
      expect(body).toContain(`<strong>${userId}</strong>`);
      expect(body).toContain(`name="csrf" value="${session.csrf}"`);
    }
  });

  it("?welcome=1 показывает баннер «Account created»", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const res = await fetch(
      `${running.baseUrl}/__liveshare/profile?welcome=1`,
      { headers: { cookie: session.cookie }, redirect: "manual" },
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("Account created");
  });
});

describe("профиль: отображаемое имя", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("сохраняет displayName, пишет аудит и показывает флеш", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "profile",
      csrf: session.csrf,
      displayName: "  New Name  ",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/__liveshare/profile?saved=profile");
    expect(running.relay.users.find("viewer1")?.displayName).toBe("New Name");

    const event = recentAudit(running.relay).find(
      (item) => item["event"] === "user.profile.update",
    );
    expect(event?.["actor_key"]).toBe("relay:default:viewer1");
    expect(event?.["detail"]).toBe("user=viewer1");

    const page = await fetch(
      `${running.baseUrl}/__liveshare/profile?saved=profile`,
      { headers: { cookie: session.cookie }, redirect: "manual" },
    );
    expect(page.status).toBe(200);
    const body = await page.text();
    expect(body).toContain("Profile saved.");
    expect(body).toContain("New Name");
  });

  it("пустое имя — 400, значение сохранено в форме", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "profile",
      csrf: session.csrf,
      displayName: "   ",
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("Display name must not be empty.");
    expect(running.relay.users.find("viewer1")?.displayName).toBe(
      "viewer1 display",
    );
  });

  it("имя длиннее 120 символов — 400", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "profile",
      csrf: session.csrf,
      displayName: "x".repeat(121),
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain(
      "Display name must be at most 120 characters.",
    );
    expect(running.relay.users.find("viewer1")?.displayName).toBe(
      "viewer1 display",
    );
  });
});

describe("профиль: пароль", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  /** Войти как viewer через обычную страницу входа. */
  const tryLogin = (user: string, password: string): Promise<Response> =>
    fetch(`${running.baseUrl}/__liveshare/viewer-login`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ user, password, returnTo: "/" }),
      redirect: "manual",
    });

  it("неверный текущий пароль — 400, пароль не меняется", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "password",
      csrf: session.csrf,
      current: "wrong-password-123",
      password: "new-password-123",
      confirm: "new-password-123",
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("Current password is not correct.");
    // Старый пароль по-прежнему работает, новый — нет.
    expect((await tryLogin("viewer1", PASSWORD)).status).toBe(302);
    expect((await tryLogin("viewer1", "new-password-123")).status).toBe(401);
  });

  it("успешная смена: 303, новая cookie, старый сеанс мёртв, пароли переключились", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const other = sessionFor(running.relay, "viewer1");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "password",
      csrf: session.csrf,
      current: PASSWORD,
      password: "new-password-123",
      confirm: "new-password-123",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(
      "/__liveshare/profile?saved=password",
    );
    const fresh =
      res.headers
        .getSetCookie()
        .find((line) => line.startsWith("relay_viewer_session=")) ?? "";
    expect(fresh).not.toBe("");
    expect(fresh).not.toContain("Max-Age=0");
    const freshCookie = `relay_viewer_session=${/^[^=]+=([^;]*)/u.exec(fresh)?.[1] ?? ""}`;

    // Старые сеансы (в том числе на других устройствах) больше не действуют.
    for (const stale of [session.cookie, other.cookie]) {
      const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
        headers: { cookie: stale },
        redirect: "manual",
      });
      expect(page.status).toBe(303);
    }
    // Новый сеанс работает.
    const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: freshCookie },
      redirect: "manual",
    });
    expect(page.status).toBe(200);

    expect((await tryLogin("viewer1", PASSWORD)).status).toBe(401);
    expect((await tryLogin("viewer1", "new-password-123")).status).toBe(302);

    const event = recentAudit(running.relay).find(
      (item) => item["event"] === "user.password.changed",
    );
    expect(event?.["actor_key"]).toBe("relay:default:viewer1");
    expect(event?.["detail"]).toBe("user=viewer1");
  });

  it("короткий новый пароль и несовпадение — 400", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const short = await postProfile(running.baseUrl, session.cookie, {
      action: "password",
      csrf: session.csrf,
      current: PASSWORD,
      password: "short",
      confirm: "short",
    });
    expect(short.status).toBe(400);
    expect(await short.text()).toContain(
      "Password must be at least 8 characters.",
    );
    const mismatch = await postProfile(running.baseUrl, session.cookie, {
      action: "password",
      csrf: session.csrf,
      current: PASSWORD,
      password: "new-password-123",
      confirm: "new-password-124",
    });
    expect(mismatch.status).toBe(400);
    expect(await mismatch.text()).toContain("Passwords do not match.");
  });

  it("смена пароля из admin-сессии перевыпускает admin-cookie", async () => {
    const session = sessionFor(running.relay, "mixed1", "admin");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "password",
      csrf: session.csrf,
      current: PASSWORD,
      password: "new-password-123",
      confirm: "new-password-123",
    });
    expect(res.status).toBe(303);
    const line =
      res.headers
        .getSetCookie()
        .find((item) => item.startsWith("relay_admin_session=")) ?? "";
    expect(line).not.toBe("");
    expect(line).not.toContain("Max-Age=0");
  });

  it("аккаунт без пароля: формы нет, вместо неё подсказка", async () => {
    running.relay.stores.users.create({
      userId: "nopass",
      subjectId: "nopass",
      displayName: "No Pass",
      passwordHash: undefined,
      roles: ["viewer"],
      now: Date.now(),
    });
    const session = sessionFor(running.relay, "nopass");
    const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: session.cookie },
      redirect: "manual",
    });
    expect(page.status).toBe(200);
    const body = await page.text();
    expect(body).toContain(
      "You sign in with a key. Ask your administrator to set a password.",
    );
    expect(body).not.toContain('name="current"');

    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "password",
      csrf: session.csrf,
      current: "whatever-123",
      password: "new-password-123",
      confirm: "new-password-123",
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain(
      "You sign in with a key. Ask your administrator to set a password.",
    );
    expect(running.relay.users.find("nopass")?.passwordHash).toBeUndefined();
  });
});

describe("профиль: роли", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  /** Текущие роли пользователя. */
  const rolesOf = (userId: string): readonly string[] =>
    running.relay.users.find(userId)?.roles ?? [];

  it("единственный owner может снять с себя owner (guard не применяется)", async () => {
    const session = sessionFor(running.relay, "owner1", "owner");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "roles",
      csrf: session.csrf,
      roles: ["viewer"],
      confirmRemoveOwner: "1",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/__liveshare/profile?saved=roles");
    expect(rolesOf("owner1")).toEqual(["viewer"]);

    const event = recentAudit(running.relay).find(
      (item) => item["event"] === "user.profile.roles",
    );
    expect(event?.["actor_key"]).toBe("relay:default:owner1");
    expect(event?.["detail"]).toBe("user=owner1 roles=viewer");
  });

  it("снятие owner без подтверждения — 400, роли не меняются", async () => {
    const session = sessionFor(running.relay, "owner1", "owner");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "roles",
      csrf: session.csrf,
      roles: ["viewer"],
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain(
      "Confirm that you want to remove the owner role.",
    );
    expect(rolesOf("owner1")).toEqual(["owner"]);
  });

  it("страница owner предупреждает о снятии роли", async () => {
    const session = sessionFor(running.relay, "owner1", "owner");
    const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: session.cookie },
      redirect: "manual",
    });
    const body = await page.text();
    expect(body).toContain(
      "Removing the owner role stops you from sharing new sessions, and links you already sent to viewers may stop working",
    );
    expect(body).toContain('name="confirmRemoveOwner"');
  });

  it("снять обе роли нельзя: набор не может стать пустым", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "roles",
      csrf: session.csrf,
      roles: [],
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("Choose at least one role.");
    expect(rolesOf("viewer1")).toEqual(["viewer"]);
  });

  it("добавление owner: viewer → owner+viewer", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "roles",
      csrf: session.csrf,
      roles: ["viewer", "owner"],
    });
    expect(res.status).toBe(303);
    expect(rolesOf("viewer1")).toEqual(["owner", "viewer"]);
  });

  it("роль admin сохраняется и не показывается в форме", async () => {
    const session = sessionFor(running.relay, "mixed1");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "roles",
      csrf: session.csrf,
      roles: ["viewer"],
    });
    expect(res.status).toBe(303);
    // Роли читаются из БД по алфавиту (`ORDER BY role`): admin, viewer.
    expect(rolesOf("mixed1")).toEqual(["admin", "viewer"]);

    const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: session.cookie },
      redirect: "manual",
    });
    const body = await page.text();
    expect(body).toContain('<span class="badge">admin</span>');
    expect(body).not.toContain('name="roles" value="admin"');
    expect(body).not.toContain('name="roles" value="banned"');
  });

  it("watch-only показывается как deprecated и снимается кнопкой Remove", async () => {
    const session = sessionFor(running.relay, "watch1");
    const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: session.cookie },
      redirect: "manual",
    });
    const body = await page.text();
    expect(body).toContain("watch-only (deprecated)");
    expect(body).toContain('value="remove-watch-only"');
    expect(body).not.toContain('name="roles" value="watch-only"');

    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "remove-watch-only",
      csrf: session.csrf,
    });
    expect(res.status).toBe(303);
    expect(rolesOf("watch1")).toEqual(["viewer"]);
    const event = recentAudit(running.relay).find(
      (item) => item["event"] === "user.profile.roles",
    );
    expect(event?.["detail"]).toBe("user=watch1 roles=viewer");
  });

  it("единственную роль watch-only снять нельзя (кнопки нет, POST — 400)", async () => {
    running.relay.stores.users.create({
      userId: "wo1",
      subjectId: "wo1",
      displayName: "Watch Only",
      passwordHash: undefined,
      roles: ["watch-only"],
      now: Date.now(),
    });
    const session = sessionFor(running.relay, "wo1");
    const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: session.cookie },
      redirect: "manual",
    });
    const body = await page.text();
    expect(body).toContain("watch-only (deprecated)");
    expect(body).not.toContain('value="remove-watch-only"');

    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "remove-watch-only",
      csrf: session.csrf,
    });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("Choose at least one role.");
    expect(rolesOf("wo1")).toEqual(["watch-only"]);
  });
});

describe("профиль: CSRF и выход", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("POST без csrf — 403, мутация не применяется", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "profile",
      displayName: "Hacked",
    });
    expect(res.status).toBe(403);
    expect(running.relay.users.find("viewer1")?.displayName).toBe(
      "viewer1 display",
    );
  });

  it("POST с чужим csrf — 403", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const stranger = sessionFor(running.relay, "owner1", "owner");
    const res = await postProfile(running.baseUrl, session.cookie, {
      action: "profile",
      csrf: stranger.csrf,
      displayName: "Hacked",
    });
    expect(res.status).toBe(403);
    expect(running.relay.users.find("viewer1")?.displayName).toBe(
      "viewer1 display",
    );
  });

  it("logout отзывает все сеансы, чистит три cookie и пишет аудит", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const other = sessionFor(running.relay, "viewer1", "owner");
    const res = await fetch(`${running.baseUrl}/__liveshare/profile/logout`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: session.cookie,
      },
      body: new URLSearchParams({ csrf: session.csrf }),
      redirect: "manual",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/__liveshare/viewer-login");
    const cleared = res.headers
      .getSetCookie()
      .map((line) => line.split("=")[0]);
    expect(new Set(cleared)).toEqual(
      new Set([COOKIE_NAMES.admin, COOKIE_NAMES.owner, COOKIE_NAMES.viewer]),
    );
    for (const line of res.headers.getSetCookie()) {
      expect(line).toContain("Max-Age=0");
    }

    // Ни текущий, ни другой сеанс пользователя больше не работает.
    for (const stale of [session.cookie, other.cookie]) {
      const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
        headers: { cookie: stale },
        redirect: "manual",
      });
      expect(page.status).toBe(303);
    }

    const event = recentAudit(running.relay).find(
      (item) => item["event"] === "user.sessions.revoked",
    );
    expect(event?.["actor_key"]).toBe("relay:default:viewer1");
    expect(event?.["detail"]).toBe("user=viewer1");
  });

  it("logout без сеанса — 303 на страницу входа", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/profile/logout`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf: "whatever" }),
      redirect: "manual",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(LOGIN_URL);
  });

  it("logout без csrf — 403, сеанс жив", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const res = await fetch(`${running.baseUrl}/__liveshare/profile/logout`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: session.cookie,
      },
      body: new URLSearchParams({}),
      redirect: "manual",
    });
    expect(res.status).toBe(403);
    const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: session.cookie },
      redirect: "manual",
    });
    expect(page.status).toBe(200);
  });

  it("GET на /__liveshare/profile/logout — 405", async () => {
    const res = await fetch(`${running.baseUrl}/__liveshare/profile/logout`, {
      redirect: "manual",
    });
    expect(res.status).toBe(405);
  });
});

describe("профиль: блок Connect your DSH", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("viewer не видит блок настройки DSH", async () => {
    const session = sessionFor(running.relay, "viewer1");
    const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: session.cookie },
      redirect: "manual",
    });
    const body = await page.text();
    expect(body).not.toContain("Connect your DSH");
    expect(body).not.toContain("liveshare-share-host");
  });

  it("owner видит сниппет со своим subjectId и адресом релея", async () => {
    const session = sessionFor(running.relay, "owner1", "owner");
    const page = await fetch(`${running.baseUrl}/__liveshare/profile`, {
      headers: { cookie: session.cookie },
      redirect: "manual",
    });
    const body = await page.text();
    expect(body).toContain("Connect your DSH");
    expect(body).toContain("id: liveshare-share-host");
    expect(body).toContain("ownerIdentityProvider: relay");
    expect(body).toContain("ownerIdentityTenant: default");
    expect(body).toContain("ownerIdentitySubject: owner1");
    expect(body).toContain("https://relay.example.test");
  });
});
