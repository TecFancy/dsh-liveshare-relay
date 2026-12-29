/**
 * Тесты веб-панели администратора `/__liveshare/admin-ui/*` (§7).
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

const PASSWORD = "user-password-123";

/** Запущенный релей для HTTP-сценариев. */
interface Running {
  readonly relay: Relay;
  readonly baseUrl: string;
  readonly dir: string;
}

/**
 * Запустить релей с админ-панелью и набором пользователей.
 * @param extraEnv - дополнительные переменные окружения (перекрывают дефолты).
 * @returns релей, базовый URL и временный каталог.
 */
async function startRelay(extraEnv: NodeJS.ProcessEnv = {}): Promise<Running> {
  const dir = mkdtempSync(join(tmpdir(), "relay-admin-ui-"));
  const usersFile = join(dir, "users.yaml");
  const hash = await hashPassword(PASSWORD);
  const entries: readonly {
    readonly id: string;
    readonly displayName?: string;
    readonly roles: readonly string[];
  }[] = [
    { id: "admin1", displayName: "Admin One", roles: ["admin", "viewer"] },
    { id: "admin2", displayName: "Admin Two", roles: ["admin"] },
    { id: "owner1", displayName: "Owner One", roles: ["owner"] },
    { id: "viewer1", displayName: "Viewer One", roles: ["viewer"] },
    // displayName со `<script>` — проверка экранирования разметки (§7.5).
    {
      id: "xss1",
      displayName: "<script>alert(1)</script>",
      roles: ["viewer"],
    },
  ];
  const lines: string[] = ["users:"];
  for (const entry of entries) {
    lines.push(`  ${entry.id}:`);
    lines.push(`    subjectId: ${entry.id}`);
    lines.push(
      `    displayName: ${
        entry.displayName === undefined
          ? entry.id
          : JSON.stringify(entry.displayName)
      }`,
    );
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
    RELAY_ADMIN_UI_ENABLED: "true",
  };
  Object.assign(env, extraEnv);
  const relay = createRelay(loadConfig(env));
  const { port } = await relay.listen();
  return { relay, baseUrl: `http://127.0.0.1:${String(port)}`, dir };
}

/** Значение поля формы: строка или список. */
type FormValue = string | readonly string[];

/**
 * Отправить форму панели.
 * @param baseUrl - базовый URL релея.
 * @param path - путь панели (начинается с `/__liveshare/admin-ui`).
 * @param cookie - cookie admin-сессии (может быть пустой).
 * @param fields - поля формы.
 * @returns ответ без следования редиректам.
 */
async function postForm(
  baseUrl: string,
  path: string,
  cookie: string,
  fields: Readonly<Record<string, FormValue>>,
): Promise<Response> {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(fields)) {
    if (typeof value === "string") params.append(key, value);
    else for (const item of value) params.append(key, item);
  }
  return fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...(cookie === "" ? {} : { cookie }),
    },
    body: params,
    redirect: "manual",
  });
}

/** Сессия админа: cookie и CSRF-токен (взят из формы страницы списка). */
interface AdminSession {
  readonly cookie: string;
  readonly csrf: string;
}

/**
 * Войти в панель как `admin1` и достать CSRF-токен из формы.
 * @param running - запущенный релей.
 * @returns cookie и CSRF-токен.
 */
async function adminLogin(running: Running): Promise<AdminSession> {
  const res = await postForm(running.baseUrl, "/__liveshare/admin-ui/login", "", {
    user: "admin1",
    password: PASSWORD,
    returnTo: "/__liveshare/admin-ui/",
  });
  expect(res.status).toBe(303);
  const raw = res.headers.get("set-cookie") ?? "";
  const token = /relay_admin_session=([^;]+)/u.exec(raw)?.[1] ?? "";
  expect(token).not.toBe("");
  const cookie = `relay_admin_session=${token}`;
  const page = await fetch(`${running.baseUrl}/__liveshare/admin-ui/`, {
    headers: { cookie },
  });
  expect(page.status).toBe(200);
  const csrf =
    /name="csrf" value="([^"]+)"/u.exec(await page.text())?.[1] ?? "";
  expect(csrf).not.toBe("");
  return { cookie, csrf };
}

/**
 * GET страницы панели с cookie.
 * @param running - релей.
 * @param path - путь панели.
 * @param cookie - cookie admin-сессии.
 * @returns ответ.
 */
function getUi(
  running: Running,
  path: string,
  cookie: string,
): Promise<Response> {
  return fetch(`${running.baseUrl}${path}`, {
    headers: cookie === "" ? {} : { cookie },
    redirect: "manual",
  });
}

describe("админ-панель: контур выключен", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay({ RELAY_ADMIN_UI_ENABLED: "" });
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("RELAY_ADMIN_UI_ENABLED=false → 404 на / и /login", async () => {
    for (const path of [
      "/__liveshare/admin-ui/",
      "/__liveshare/admin-ui/login",
      "/__liveshare/admin-ui/?tab=deleted",
    ]) {
      const res = await getUi(running, path, "");
      expect(res.status).toBe(404);
    }
  });
});

describe("админ-панель: вход", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("страница входа: поля, ссылки и x-frame-options: DENY", async () => {
    const res = await getUi(running, "/__liveshare/admin-ui/login", "");
    expect(res.status).toBe(200);
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("cache-control")).toContain("no-store");
    const body = await res.text();
    expect(body).toContain('name="user"');
    expect(body).toContain('name="password"');
    expect(body).toContain('name="returnTo"');
    expect(body).toContain("Viewer sign in");
    expect(body).toContain("Owner sign in");
    expect(body).toContain("/__liveshare/profile");
  });

  it("неверные данные → 401 без cookie", async () => {
    const res = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/login",
      "",
      { user: "admin1", password: "wrong-password-123", returnTo: "/" },
    );
    expect(res.status).toBe(401);
    expect(res.headers.get("set-cookie")).toBeNull();
    expect(await res.text()).toContain("Invalid user or password.");
  });

  it("не-админ: 403 без Set-Cookie", async () => {
    const res = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/login",
      "",
      { user: "viewer1", password: PASSWORD, returnTo: "/" },
    );
    expect(res.status).toBe(403);
    expect(res.headers.get("set-cookie")).toBeNull();
    expect(await res.text()).toContain(
      "Access denied — administrator privileges are required.",
    );
  });

  it("админ: 303 в returnTo и cookie relay_admin_session", async () => {
    const res = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/login",
      "",
      {
        user: "admin1",
        password: PASSWORD,
        returnTo: "/__liveshare/admin-ui/invitations",
      },
    );
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(
      "/__liveshare/admin-ui/invitations",
    );
    const cookieLine = res.headers.get("set-cookie") ?? "";
    expect(cookieLine).toContain("relay_admin_session=");
    expect(cookieLine).toContain("HttpOnly");
    expect(cookieLine).toContain("SameSite=Lax");
    expect(cookieLine).toContain("Secure");
  });

  it("returnTo=/\\evil схлопывается в / (safeReturnTo)", async () => {
    const res = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/login",
      "",
      { user: "admin1", password: PASSWORD, returnTo: "/\\evil" },
    );
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/");
  });

  it("GET /login с валидной сессией → 303 в returnTo", async () => {
    const session = await adminLogin(running);
    const res = await getUi(
      running,
      "/__liveshare/admin-ui/login?returnTo=%2F__liveshare%2Fadmin-ui%2Faudit",
      session.cookie,
    );
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/__liveshare/admin-ui/audit");
  });

  it("аноним на /__liveshare/admin-ui/ → 303 на вход с returnTo", async () => {
    const res = await getUi(running, "/__liveshare/admin-ui/", "");
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(
      "/__liveshare/admin-ui/login?returnTo=%2F__liveshare%2Fadmin-ui%2F",
    );
  });

  it("адрес без слэша уводит на список", async () => {
    const res = await getUi(running, "/__liveshare/admin-ui", "");
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/__liveshare/admin-ui/");
  });

  it("logout: 303 на login, cookie очищена, сессия отозвана", async () => {
    const session = await adminLogin(running);
    const res = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/logout",
      session.cookie,
      { csrf: session.csrf },
    );
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/__liveshare/admin-ui/login");
    expect(res.headers.get("set-cookie") ?? "").toContain("Max-Age=0");
    // Старая cookie больше не открывает панель.
    const page = await getUi(running, "/__liveshare/admin-ui/", session.cookie);
    expect(page.status).toBe(303);
  });
});

describe("админ-панель: список пользователей", () => {
  let running: Running;
  let session: AdminSession;

  beforeEach(async () => {
    running = await startRelay();
    session = await adminLogin(running);
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("показывает активных; вкладка Deleted — удалённых", async () => {
    const active = await getUi(running, "/__liveshare/admin-ui/", session.cookie);
    expect(active.status).toBe(200);
    expect(active.headers.get("x-frame-options")).toBe("DENY");
    const body = await active.text();
    expect(body).toContain("admin1");
    expect(body).toContain("Owner One");
    expect(body).toContain("Invitations");
    expect(body).toContain("/__liveshare/admin-ui/invitations#new");
    expect(body).toContain("Audit");

    running.relay.stores.users.softDelete("viewer1", Date.now());
    const list = await (
      await getUi(running, "/__liveshare/admin-ui/", session.cookie)
    ).text();
    expect(list).not.toContain("Viewer One");
    const deleted = await (
      await getUi(running, "/__liveshare/admin-ui/?tab=deleted", session.cookie)
    ).text();
    expect(deleted).toContain("Viewer One");
    expect(deleted).toContain('<span class="badge muted">deleted</span>');
  });

  it("поиск ?q= — подстрока по логину и displayName, регистронезависимо", async () => {
    const byLogin = await (
      await getUi(running, "/__liveshare/admin-ui/?q=OWN", session.cookie)
    ).text();
    expect(byLogin).toContain("owner1");
    expect(byLogin).not.toContain("viewer1");

    const byName = await (
      await getUi(
        running,
        "/__liveshare/admin-ui/?q=admin%20two",
        session.cookie,
      )
    ).text();
    expect(byName).toContain("admin2");
    expect(byName).not.toContain("admin1");
  });

  it("бейджи статуса: pending activation и non-standard identifier", async () => {
    const now = Date.now();
    running.relay.stores.users.create({
      userId: "nopass",
      subjectId: "nopass",
      displayName: "No Pass",
      passwordHash: undefined,
      roles: ["viewer"],
      now,
    });
    running.relay.stores.users.create({
      userId: "user@example.com",
      subjectId: "user@example.com",
      displayName: "Legacy",
      passwordHash: "scrypt$c2FsdA$aGFzaA",
      roles: ["viewer"],
      now,
    });
    const pending = await (
      await getUi(running, "/__liveshare/admin-ui/?q=nopass", session.cookie)
    ).text();
    expect(pending).toContain("pending activation");
    const legacy = await (
      await getUi(
        running,
        `/__liveshare/admin-ui/?q=${encodeURIComponent("example.com")}`,
        session.cookie,
      )
    ).text();
    expect(legacy).toContain("non-standard identifier");
  });

  it("displayName со <script> экранируется", async () => {
    const body = await (
      await getUi(running, "/__liveshare/admin-ui/?q=xss1", session.cookie)
    ).text();
    expect(body).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(body).not.toContain("<script>alert(1)</script>");
  });

  it("маршрутов users/new и POST users нет: аккаунт не создаётся", async () => {
    const before = running.relay.stores.users.list().length;
    const newPage = await getUi(
      running,
      "/__liveshare/admin-ui/users/new",
      session.cookie,
    );
    expect(newPage.status).toBe(404);
    expect(newPage.headers.get("x-frame-options")).toBe("DENY");
    expect(running.relay.users.find("new")).toBeUndefined();

    const post = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/users",
      session.cookie,
      { csrf: session.csrf, userId: "created1", roles: "viewer" },
    );
    expect(post.status).toBe(404);
    expect(running.relay.users.find("created1")).toBeUndefined();
    expect(running.relay.stores.users.list().length).toBe(before);
  });

  it("неизвестный пользователь → 404 HTML", async () => {
    const res = await getUi(
      running,
      "/__liveshare/admin-ui/users/ghost",
      session.cookie,
    );
    expect(res.status).toBe(404);
    expect(res.headers.get("content-type") ?? "").toContain("text/html");
    expect(await res.text()).toContain("This user does not exist.");
  });
});

describe("админ-панель: приглашения", () => {
  let running: Running;
  let session: AdminSession;

  beforeEach(async () => {
    running = await startRelay();
    session = await adminLogin(running);
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  /**
   * Выпустить приглашение через панель.
   * @param fields - дополнительные поля формы.
   * @returns ответ.
   */
  const issue = (
    fields: Readonly<Record<string, FormValue>> = {},
  ): Promise<Response> =>
    postForm(running.baseUrl, "/__liveshare/admin-ui/invitations", session.cookie, {
      csrf: session.csrf,
      ...fields,
    });

  it("выпуск: ссылка показана один раз (200), в аудите и таблице токена нет", async () => {
    const res = await issue();
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain(
      "This link is shown only once. Send it to the person you are inviting.",
    );
    expect(body).toContain('data-copy-target="invite-link-text"');
    const token =
      /https:\/\/relay\.example\.test\/__liveshare\/register\?token=([A-Za-z0-9_-]+)/u.exec(
        body,
      )?.[1] ?? "";
    expect(token).not.toBe("");

    // В аудит токен не попадает.
    const event = running.relay.stores.audit
      .listRecent(50)
      .find((item) => item["event"] === "admin.invite.create");
    expect(event?.["actor_key"]).toBe("relay:default:admin1");
    expect(String(event?.["detail"] ?? "")).not.toContain(token);

    // В БД только хеш токена.
    const record = running.relay.stores.invites.getByTokenHash(hashToken(token));
    const inviteId = record?.inviteId ?? "";
    expect(inviteId).not.toBe("");

    const pending = await (
      await getUi(
        running,
        "/__liveshare/admin-ui/invitations?tab=pending",
        session.cookie,
      )
    ).text();
    expect(pending).toContain(inviteId);
    expect(pending).toContain("Revoke");
    expect(pending).not.toContain(token);
  });

  it("Revoke отзывает pending и уводит на список", async () => {
    await issue();
    const record = running.relay.stores.invites.list()[0];
    const inviteId = record?.inviteId ?? "";
    expect(inviteId).not.toBe("");

    const res = await postForm(
      running.baseUrl,
      `/__liveshare/admin-ui/invitations/${encodeURIComponent(inviteId)}/revoke`,
      session.cookie,
      { csrf: session.csrf },
    );
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/__liveshare/admin-ui/invitations");
    expect(running.relay.stores.invites.getById(inviteId)?.revokedAt).toBeTypeOf(
      "number",
    );

    const revoked = await (
      await getUi(
        running,
        "/__liveshare/admin-ui/invitations?tab=revoked",
        session.cookie,
      )
    ).text();
    expect(revoked).toContain(inviteId);
    const pending = await (
      await getUi(
        running,
        "/__liveshare/admin-ui/invitations?tab=pending",
        session.cookie,
      )
    ).text();
    expect(pending).not.toContain(inviteId);
  });

  it("Valid for (days): 3 дня — срок; мусор и границы — 400", async () => {
    const ok = await issue({ ttlDays: "3" });
    expect(ok.status).toBe(200);
    const token =
      /token=([A-Za-z0-9_-]+)/u.exec(await ok.text())?.[1] ?? "";
    const record = running.relay.stores.invites.getByTokenHash(hashToken(token));
    expect((record?.expiresAt ?? 0) - (record?.createdAt ?? 0)).toBe(
      3 * 24 * 3600_000,
    );

    for (const bad of ["0", "366", "-1", "1.5", "abc"]) {
      const res = await issue({ ttlDays: bad });
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(
        "Valid for (days) must be a whole number between 1 and 365.",
      );
      expect(html).toContain(`value="${bad}"`);
    }
  });

  it("POST без csrf → 403, приглашение не создано", async () => {
    const before = running.relay.stores.invites.list().length;
    const res = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/invitations",
      session.cookie,
      { ttlDays: "3" },
    );
    expect(res.status).toBe(403);
    expect(running.relay.stores.invites.list().length).toBe(before);
  });

  it("отзыв неизвестного приглашения → 404 HTML", async () => {
    const res = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/invitations/nope/revoke",
      session.cookie,
      { csrf: session.csrf },
    );
    expect(res.status).toBe(404);
    expect(await res.text()).toContain("This invitation does not exist.");
  });
});

describe("админ-панель: приглашения без RELAY_PUBLIC_URL", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay({ RELAY_PUBLIC_URL: "" });
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("подсказка Set RELAY_PUBLIC_URL to issue invite links", async () => {
    const session = await adminLogin(running);
    const res = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/invitations",
      session.cookie,
      { csrf: session.csrf },
    );
    expect(res.status).toBe(409);
    expect(await res.text()).toContain(
      "Set RELAY_PUBLIC_URL to issue invite links",
    );
    expect(running.relay.stores.invites.list()).toHaveLength(0);
  });
});

describe("админ-панель: карточка пользователя", () => {
  let running: Running;
  let session: AdminSession;

  beforeEach(async () => {
    running = await startRelay();
    session = await adminLogin(running);
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  /**
   * Карточка пользователя.
   * @param userId - логин.
   * @returns ответ.
   */
  const card = (userId: string): Promise<Response> =>
    getUi(
      running,
      `/__liveshare/admin-ui/users/${encodeURIComponent(userId)}`,
      session.cookie,
    );

  /**
   * Мутация на карточке.
   * @param userId - логин.
   * @param action - имя действия.
   * @param fields - поля формы.
   * @returns ответ.
   */
  const act = (
    userId: string,
    action: string,
    fields: Readonly<Record<string, FormValue>> = {},
  ): Promise<Response> =>
    postForm(
      running.baseUrl,
      `/__liveshare/admin-ui/users/${encodeURIComponent(userId)}/${action}`,
      session.cookie,
      { csrf: session.csrf, ...fields },
    );

  it("owner видит блок DSH и ссылку на аудит; viewer — нет", async () => {
    const owner = await card("owner1");
    expect(owner.status).toBe(200);
    const ownerBody = await owner.text();
    expect(ownerBody).toContain("Connect your DSH");
    expect(ownerBody).toContain("ownerIdentitySubject: owner1");
    expect(ownerBody).toContain("/__liveshare/admin-ui/audit?user=owner1");
    expect(ownerBody).toContain('name="roles" value="owner" checked');
    expect(ownerBody).toContain("Reset password");
    // subjectId — только для чтения: поля ввода с таким именем нет.
    expect(ownerBody).not.toContain('name="subjectId"');

    const viewerBody = await (await card("viewer1")).text();
    expect(viewerBody).not.toContain("Connect your DSH");
    expect(viewerBody).toContain('name="roles" value="viewer" checked');
    expect(viewerBody).not.toContain('value="admin" checked');
    expect(viewerBody).toContain(
      "I understand the user will be signed out and moved to Deleted",
    );
  });

  it("сохранение displayName → 303 на карточку и аудит", async () => {
    const res = await act("viewer1", "profile", {
      displayName: "  New Viewer  ",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(
      "/__liveshare/admin-ui/users/viewer1",
    );
    expect(running.relay.users.find("viewer1")?.displayName).toBe("New Viewer");
    const event = running.relay.stores.audit
      .listRecent(50)
      .find((item) => item["event"] === "admin.user.update");
    expect(event?.["actor_key"]).toBe("relay:default:admin1");
    expect(event?.["detail"]).toBe("user=viewer1");

    const empty = await act("viewer1", "profile", { displayName: "   " });
    expect(empty.status).toBe(400);
    expect(await empty.text()).toContain("Display name must not be empty.");
    expect(running.relay.users.find("viewer1")?.displayName).toBe("New Viewer");
  });

  it("роли: снятие последнего owner → 409 с текстом guard; смена набора работает", async () => {
    const denied = await act("owner1", "roles", { roles: ["viewer"] });
    expect(denied.status).toBe(409);
    expect(await denied.text()).toContain(
      "This is the last account that can authorize a Harness host — promote another owner first.",
    );
    expect(running.relay.users.find("owner1")?.roles).toEqual(["owner"]);

    const empty = await act("viewer1", "roles", { roles: [] });
    expect(empty.status).toBe(400);
    expect(await empty.text()).toContain("Choose at least one role.");

    const ok = await act("viewer1", "roles", { roles: ["viewer", "owner"] });
    expect(ok.status).toBe(303);
    expect(ok.headers.get("location")).toBe(
      "/__liveshare/admin-ui/users/viewer1",
    );
    expect(running.relay.users.find("viewer1")?.roles).toEqual([
      "owner",
      "viewer",
    ]);
  });

  it("disable/enable: состояние и бейдж", async () => {
    const res = await act("viewer1", "disable");
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(
      "/__liveshare/admin-ui/users/viewer1",
    );
    expect(running.relay.users.find("viewer1")?.disabled).toBe(true);
    const body = await (await card("viewer1")).text();
    expect(body).toContain('<span class="badge warn">disabled</span>');
    expect(body).toContain("Enable");

    const back = await act("viewer1", "enable");
    expect(back.status).toBe(303);
    expect(running.relay.users.find("viewer1")?.disabled).toBe(false);
  });

  it("POST без csrf → 403, мутация не применена", async () => {
    const res = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/users/viewer1/profile",
      session.cookie,
      { displayName: "Hacked" },
    );
    expect(res.status).toBe(403);
    expect(running.relay.users.find("viewer1")?.displayName).toBe("Viewer One");
  });
});

describe("админ-панель: пароль и удаление пользователя", () => {
  let running: Running;
  let session: AdminSession;

  beforeEach(async () => {
    running = await startRelay();
    session = await adminLogin(running);
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  /**
   * Мутация на карточке.
   * @param userId - логин.
   * @param action - имя действия.
   * @param fields - поля формы.
   * @returns ответ.
   */
  const act = (
    userId: string,
    action: string,
    fields: Readonly<Record<string, FormValue>> = {},
  ): Promise<Response> =>
    postForm(
      running.baseUrl,
      `/__liveshare/admin-ui/users/${encodeURIComponent(userId)}/${action}`,
      session.cookie,
      { csrf: session.csrf, ...fields },
    );

  /**
   * Попытка входа через viewer-страницу.
   * @param user - логин.
   * @param password - пароль.
   * @returns ответ.
   */
  const tryLogin = (user: string, password: string): Promise<Response> =>
    fetch(`${running.baseUrl}/__liveshare/viewer-login`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ user, password, returnTo: "/" }),
      redirect: "manual",
    });

  it("сброс пароля: 303, новый пароль работает, старый — нет", async () => {
    const res = await act("viewer1", "password", {
      password: "new-password-123",
    });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(
      "/__liveshare/admin-ui/users/viewer1",
    );
    expect((await tryLogin("viewer1", "new-password-123")).status).toBe(302);
    expect((await tryLogin("viewer1", PASSWORD)).status).toBe(401);
    const event = running.relay.stores.audit
      .listRecent(50)
      .find((item) => item["event"] === "admin.user.reset-password");
    expect(event?.["actor_key"]).toBe("relay:default:admin1");

    const short = await act("viewer1", "password", { password: "short" });
    expect(short.status).toBe(400);
    expect(await short.text()).toContain(
      "Password must be at least 8 characters.",
    );
  });

  it("Set password для аккаунта без пароля (pending activation)", async () => {
    running.relay.stores.users.create({
      userId: "nopass",
      subjectId: "nopass",
      displayName: "No Pass",
      passwordHash: undefined,
      roles: ["viewer"],
      now: Date.now(),
    });
    const before = await (
      await getUi(
        running,
        "/__liveshare/admin-ui/users/nopass",
        session.cookie,
      )
    ).text();
    expect(before).toContain("<h2>Set password</h2>");
    expect(before).toContain("pending activation");

    const res = await act("nopass", "password", { password: "nopass-pass-123" });
    expect(res.status).toBe(303);
    expect((await tryLogin("nopass", "nopass-pass-123")).status).toBe(302);
  });

  it("delete: без подтверждения 400; с подтверждением 303 в Deleted; restore", async () => {
    const refused = await act("viewer1", "delete");
    expect(refused.status).toBe(400);
    expect(await refused.text()).toContain(
      "Confirm that you want to delete this user.",
    );
    expect(running.relay.users.find("viewer1")).toBeDefined();

    const deleted = await act("viewer1", "delete", { confirmDelete: "1" });
    expect(deleted.status).toBe(303);
    expect(deleted.headers.get("location")).toBe(
      "/__liveshare/admin-ui/?tab=deleted",
    );
    expect(running.relay.users.find("viewer1")).toBeUndefined();
    expect(running.relay.stores.users.find("viewer1")?.deletedAt).toBeTypeOf(
      "number",
    );

    // Карточка удалённого — только чтение и Restore.
    const readOnly = await (
      await getUi(running, "/__liveshare/admin-ui/users/viewer1", session.cookie)
    ).text();
    expect(readOnly).toContain("Restore");
    expect(readOnly).toContain('<span class="badge muted">deleted</span>');
    expect(readOnly).not.toContain('name="password"');
    expect(readOnly).not.toContain("Save roles");
    expect(readOnly).not.toContain("Save profile");

    const restored = await act("viewer1", "restore");
    expect(restored.status).toBe(303);
    expect(restored.headers.get("location")).toBe(
      "/__liveshare/admin-ui/users/viewer1",
    );
    expect(running.relay.stores.users.find("viewer1")?.deletedAt).toBeUndefined();
  });

  it("delete последнего owner → 409 с текстом guard", async () => {
    const res = await act("owner1", "delete", { confirmDelete: "1" });
    expect(res.status).toBe(409);
    expect(await res.text()).toContain(
      "This is the last account that can authorize a Harness host — promote another owner first.",
    );
    expect(running.relay.users.find("owner1")).toBeDefined();
  });
});

describe("админ-панель: снятие роли admin при активной сессии", () => {
  let running: Running;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("следующая страница → 403, cookie очищена, сессия отозвана", async () => {
    const session = await adminLogin(running);
    // admin2 остаётся администратором, поэтому guard пропускает смену ролей.
    expect(
      running.relay.stores.users.setRoles("admin1", ["viewer"], Date.now()),
    ).toBe(true);

    const res = await getUi(running, "/__liveshare/admin-ui/", session.cookie);
    expect(res.status).toBe(403);
    expect(await res.text()).toContain(
      "Access denied — administrator privileges are required",
    );
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("set-cookie") ?? "").toContain("Max-Age=0");

    // Гард отозвал сессию: следующий запрос — уже аноним (303 на вход).
    const again = await getUi(running, "/__liveshare/admin-ui/", session.cookie);
    expect(again.status).toBe(303);
  });

  it("мутация с сессией без роли admin → 403, действие не выполняется", async () => {
    const session = await adminLogin(running);
    // admin2 остаётся администратором, поэтому guard пропускает смену ролей.
    expect(
      running.relay.stores.users.setRoles("admin1", ["viewer"], Date.now()),
    ).toBe(true);

    const mutate = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/users/viewer1/disable",
      session.cookie,
      { csrf: session.csrf },
    );
    expect(mutate.status).toBe(403);
    expect(await mutate.text()).toContain(
      "Access denied — administrator privileges are required",
    );
    expect(running.relay.users.find("viewer1")?.disabled).toBe(false);
  });
});

describe("админ-панель: аудит", () => {
  let running: Running;
  let session: AdminSession;

  beforeEach(async () => {
    running = await startRelay();
    session = await adminLogin(running);
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("показывает события и фильтрует ?user=", async () => {
    const disable = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/users/viewer1/disable",
      session.cookie,
      { csrf: session.csrf },
    );
    expect(disable.status).toBe(303);
    const rename = await postForm(
      running.baseUrl,
      "/__liveshare/admin-ui/users/owner1/profile",
      session.cookie,
      { csrf: session.csrf, displayName: "Owner Renamed" },
    );
    expect(rename.status).toBe(303);

    const all = await (
      await getUi(running, "/__liveshare/admin-ui/audit", session.cookie)
    ).text();
    expect(all).toContain("admin.user.update");
    expect(all).toContain("relay:default:admin1");
    expect(all).toContain("user=viewer1");
    expect(all).toContain("user=owner1");

    const filtered = await (
      await getUi(
        running,
        "/__liveshare/admin-ui/audit?user=owner1",
        session.cookie,
      )
    ).text();
    expect(filtered).toContain("user=owner1");
    expect(filtered).not.toContain("user=viewer1");
  });
});
