/**
 * Страница регистрации по приглашению: `GET/POST /__liveshare/register` (§4).
 *
 * Страница анонимная: единственный credential — одноразовый токен из ссылки
 * приглашения. Любое несоответствие (нет токена, мусор, истёк, использован,
 * отозван) даёт одну и ту же нейтральную заглушку `400`, чтобы страница не стала
 * оракулом (§4.1). Логин, роли и пароль пользователь выбирает сам — админ при
 * выпуске приглашения их не задаёт (§3.1). CSRF-токен не нужен: сессии у анонима
 * нет, а токен приглашения известен только получателю ссылки (§4.2).
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  BodyTooLargeError,
  isSecureRequest,
  readFormAll,
  sendHtml,
  sendRedirect,
  sendText,
} from "../http/index.js";
import {
  COOKIE_NAMES,
  buildSetCookie,
  type SessionService,
} from "../auth/session.js";
import {
  MIN_PASSWORD_LENGTH,
  type AdminErrorCode,
  type AdminService,
} from "./service.js";
import {
  escapeHtml,
  renderCheckbox,
  renderDocument,
  renderError,
} from "./ui/html.js";

/** Путь страницы регистрации. */
export const REGISTER_PATH = "/__liveshare/register";

/** Куда ведёт успешная активация (§4.3). */
const PROFILE_WELCOME_URL = "/__liveshare/profile?welcome=1";

/** Предел длины displayName — та же граница, что в сервисе (§4.2). */
const MAX_DISPLAY_NAME_LENGTH = 120;

/** Зависимости страницы регистрации. */
export interface RegisterDeps {
  readonly service: AdminService;
  readonly sessions: SessionService;
  readonly trustProxy: boolean;
  readonly publicUrl: string;
  readonly maxBodyBytes: number;
  readonly now: () => number;
}

/**
 * Нейтральная заглушка недействительной ссылки (§4.1).
 *
 * Один и тот же текст для «нет токена», «мусор», «истёк», «использован» и
 * «отозван»: по ответу нельзя понять, какая именно причина.
 * @returns HTML.
 */
export function renderInvalidLink(): string {
  return renderDocument({
    title: "This registration link is invalid or has expired",
    body: `<main>
<h1>This registration link is invalid or has expired</h1>
<p class="lede">Ask your relay administrator for a new invitation.</p>
</main>`,
  });
}

/** Значения формы, которые переживают ошибку (пароли не сохраняются). */
interface FormValues {
  readonly login: string;
  readonly displayName: string;
  readonly roles: readonly string[];
}

/** Значения по умолчанию: `viewer` отмечен, `owner` — нет (§4.2). */
const DEFAULT_VALUES: FormValues = {
  login: "",
  displayName: "",
  roles: ["viewer"],
};

/**
 * Форма регистрации: 200 на `GET` с валидным токеном, 400 при ошибке формы.
 * @param options - токен (скрытое поле), сохранённые значения и текст ошибки.
 * @returns HTML.
 */
export function renderRegisterForm(options: {
  readonly token: string;
  readonly values?: FormValues;
  readonly error?: string;
}): string {
  const values = options.values ?? DEFAULT_VALUES;
  const roles = values.roles;
  const body = `<main>
<h1>Create your relay account</h1>
<p class="lede">Choose a login and a password. The login is also the identity this relay uses for your shares.</p>
${renderError(options.error)}
<form method="post" action="${REGISTER_PATH}">
  <input type="hidden" name="token" value="${escapeHtml(options.token)}">
  <label for="login">Login</label>
  <input id="login" name="login" value="${escapeHtml(values.login)}" autocomplete="username" required pattern="[A-Za-z0-9][A-Za-z0-9_.-]{0,63}">
  <label for="displayName">Display name (optional)</label>
  <input id="displayName" name="displayName" value="${escapeHtml(values.displayName)}" maxlength="${String(MAX_DISPLAY_NAME_LENGTH)}">
  <fieldset>
    <legend>Roles</legend>
    ${renderCheckbox("roles", "viewer", "Viewer — watch shares on this relay", roles.includes("viewer"))}
    ${renderCheckbox("roles", "owner", "Use this account to sign in to a Harness host (owner)", roles.includes("owner"))}
  </fieldset>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="new-password" minlength="${String(MIN_PASSWORD_LENGTH)}" required>
  <label for="confirm">Confirm password</label>
  <input id="confirm" name="confirm" type="password" autocomplete="new-password" minlength="${String(MIN_PASSWORD_LENGTH)}" required>
  <button type="submit">Create account</button>
</form>
</main>`;
  return renderDocument({
    title: "Create your relay account",
    body,
  });
}

/**
 * Первое значение поля формы.
 * @param form - разобранная форма.
 * @param name - имя поля.
 * @returns значение или пустая строка.
 */
function firstValue(form: Readonly<Record<string, string[]>>, name: string): string {
  return form[name]?.[0] ?? "";
}

/**
 * Текст ошибки формы по коду сервиса (§4.2).
 * @param error - код ошибки `registerFromInvite`.
 * @returns статический текст для пользователя.
 */
function registerErrorMessage(error: AdminErrorCode): string {
  switch (error) {
    case "invalid-user-id":
      return "Use 1–64 letters, digits, `.`, `-` or `_`, starting with a letter or digit.";
    case "user-exists":
      return "That username is already taken.";
    case "invalid-role":
      return "Choose at least one role.";
    case "invalid-password":
      return "Password must be at least 8 characters.";
    default:
      return "The account could not be created.";
  }
}

/**
 * Обработать `GET/POST /__liveshare/register`.
 * @param req - запрос.
 * @param res - ответ.
 * @param url - разобранный URL.
 * @param deps - зависимости.
 * @returns `true`, если маршрут обработан.
 */
export async function routeRegister(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: RegisterDeps,
): Promise<boolean> {
  if (url.pathname !== REGISTER_PATH) return false;
  if (req.method === "GET" || req.method === "HEAD") {
    const token = url.searchParams.get("token") ?? "";
    // Живость ссылки проверяется до рендера формы: мёртвая ссылка — заглушка.
    if (!deps.service.checkInvite(token).ok) {
      sendHtml(res, 400, renderInvalidLink());
      return true;
    }
    sendHtml(res, 200, renderRegisterForm({ token }));
    return true;
  }
  if (req.method !== "POST") {
    res.setHeader("allow", "GET, POST");
    sendText(res, 405, "method not allowed");
    return true;
  }
  await handleSubmit(req, res, deps);
  return true;
}

/**
 * Обработать отправку формы: создать аккаунт и выдать viewer-сессию (§4.3).
 * @param req - запрос.
 * @param res - ответ.
 * @param deps - зависимости.
 */
async function handleSubmit(
  req: IncomingMessage,
  res: ServerResponse,
  deps: RegisterDeps,
): Promise<void> {
  let form: Record<string, string[]>;
  try {
    form = await readFormAll(req, deps.maxBodyBytes);
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      sendText(res, 413, "request body too large");
      return;
    }
    sendHtml(res, 400, renderInvalidLink());
    return;
  }

  const token = firstValue(form, "token");
  // Ссылка проверяется первой: мёртвая ссылка даёт заглушку даже тогда, когда в
  // форме тоже что-то не так — иначе ошибки формы выдавали бы существование
  // приглашения (§4.1).
  if (!deps.service.checkInvite(token).ok) {
    sendHtml(res, 400, renderInvalidLink());
    return;
  }

  const values: FormValues = {
    login: firstValue(form, "login").trim(),
    displayName: firstValue(form, "displayName").trim(),
    // В роли берём только то, что предлагает форма: `admin`/`banned`/`watch-only`
    // через регистрацию не выдаются (§4.2).
    roles: (form["roles"] ?? []).filter(
      (role) => role === "owner" || role === "viewer",
    ),
  };
  const password = firstValue(form, "password");
  const confirm = firstValue(form, "confirm");
  const fail = (message: string): void => {
    sendHtml(res, 400, renderRegisterForm({ token, values, error: message }));
  };

  if (values.displayName.length > MAX_DISPLAY_NAME_LENGTH) {
    fail(
      `Display name must be at most ${String(MAX_DISPLAY_NAME_LENGTH)} characters.`,
    );
    return;
  }
  if (password !== confirm) {
    fail("Passwords do not match.");
    return;
  }

  const outcome = await deps.service.registerFromInvite(token, {
    login: values.login,
    password,
    roles: values.roles,
    displayName: values.displayName,
  });
  if (!outcome.ok) {
    // Гонку двух отправок проиграл тот, кто получил `invite-invalid`: приглашение
    // уже израсходовано — та же заглушка, что и у мёртвой ссылки.
    if (outcome.error === "invite-invalid") {
      sendHtml(res, 400, renderInvalidLink());
      return;
    }
    fail(registerErrorMessage(outcome.error));
    return;
  }

  const now = deps.now();
  const issued = deps.sessions.issue(outcome.value.userId, "viewer", now);
  res.setHeader(
    "set-cookie",
    buildSetCookie(COOKIE_NAMES.viewer, issued.token, {
      maxAgeSeconds: Math.floor((issued.expiresAt - now) / 1000),
      secure: isSecureRequest(req, deps.trustProxy, deps.publicUrl),
    }),
  );
  sendRedirect(res, 303, PROFILE_WELCOME_URL);
}
