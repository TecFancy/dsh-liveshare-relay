/**
 * owner HTTP 端点：授权、凭据、分享管理。
 *
 * 这些端点必须严格按 owner 侧的契约实现，否则 owner 会解析失败。
 * 契约来源见 `docs/protocol-gaps.md` 的「Verified」表。
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  readForm,
  readJson,
  sendJson,
  sendHtml,
  sendText,
  sendRedirect,
  BodyTooLargeError,
} from "../http/index.js";
import { hashToken, type Stores } from "../store/index.js";
import {
  verifyCredential,
  authenticateCredential,
} from "../auth/credential.js";
import { safeEqual } from "../shared/crypto.js";
import { parseSharePolicy } from "../viewer/policy.js";
import type { OwnerAuthService } from "./auth-code.js";
import type { TunnelManager } from "./tunnel.js";

/** owner 端点的依赖。 */
export interface OwnerEndpointDeps {
  readonly stores: Stores;
  readonly authService: OwnerAuthService;
  readonly tunnel: TunnelManager;
  readonly signingSecret: Buffer;
  readonly maxBodyBytes: number;
  readonly now: () => number;
}

/** 端点处理结果：是否已处理。 */
export type Handled = boolean;

/**
 * 从请求头取 owner credential。
 * @param req - 请求。
 * @returns credential 字符串，或空串。
 */
function ownerCredentialOf(req: IncomingMessage): string {
  const raw = req.headers["x-liveshare-owner-credential"];
  const value = Array.isArray(raw) ? raw[0] : raw;
  return value ?? "";
}

/**
 * 从请求头取 Bearer token。
 * @param req - 请求。
 * @returns token，或空串。
 */
function bearerOf(req: IncomingMessage): string {
  const raw = req.headers["authorization"];
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (value === undefined) return "";
  const match = /^Bearer (.+)$/u.exec(value.trim());
  return match?.[1] ?? "";
}

/**
 * 校验 owner credential 并返回 ownerId。
 *
 * 走 `authenticateCredential()` 的三轨校验（签名 + 过期 + 撤销），
 * 不手写组合逻辑——手写容易漏掉某一轨。
 * @param credential - credential 字符串。
 * @param deps - 依赖。
 * @returns ownerId，或 undefined。
 */
function authenticateOwner(
  credential: string,
  deps: OwnerEndpointDeps,
): string | undefined {
  if (credential === "") return undefined;
  const result = authenticateCredential(
    credential,
    deps.signingSecret,
    deps.stores.owners,
    hashToken,
    deps.now(),
  );
  return result.ok ? result.ownerId : undefined;
}

/**
 * 处理 `GET /__liveshare/owner-credential`：探测凭据支持。
 *
 * owner 用 `body.supported === true` 严格比较，所以必须返回布尔 true。
 */
function handleCredentialProbe(
  req: IncomingMessage,
  res: ServerResponse,
  deps: OwnerEndpointDeps,
): void {
  const credential = ownerCredentialOf(req);
  const now = deps.now();
  const payload =
    credential === ""
      ? undefined
      : verifyCredential(credential, deps.signingSecret, now);
  sendJson(res, 200, {
    supported: true,
    ...(payload === undefined
      ? {}
      : {
          ownerCredentialExpiresAt: new Date(payload.expiresAt).toISOString(),
        }),
  });
}

/**
 * 处理 `POST /__liveshare/owner-credential`：用授权码换凭据。
 *
 * 请求体：`{code, code_verifier, instanceKey}`
 * 响应：`{credential}` 或 `{error}`
 */
async function handleCredentialRedeem(
  req: IncomingMessage,
  res: ServerResponse,
  deps: OwnerEndpointDeps,
): Promise<void> {
  let body: unknown;
  try {
    body = await readJson(req, deps.maxBodyBytes);
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      sendJson(res, 413, { error: "invalid-request" });
      return;
    }
    sendJson(res, 400, { error: "invalid-request" });
    return;
  }
  if (typeof body !== "object" || body === null) {
    sendJson(res, 400, { error: "invalid-request" });
    return;
  }
  const record = body as Record<string, unknown>;
  const code = typeof record["code"] === "string" ? record["code"] : "";
  const verifier =
    typeof record["code_verifier"] === "string" ? record["code_verifier"] : "";
  if (code === "" || verifier === "") {
    sendJson(res, 400, { error: "invalid-request" });
    return;
  }

  const instanceKey =
    typeof record["instanceKey"] === "string" ? record["instanceKey"] : "";
  const result = deps.authService.redeem(
    code,
    verifier,
    instanceKey,
    deps.now(),
  );
  if (!result.ok) {
    // `code-replayed` 必须原样返回，owner 据此区分重放和一般失败
    sendJson(res, 400, { error: result.error });
    return;
  }
  sendJson(res, 200, { credential: result.credential });
}

/**
 * 处理 `GET /__liveshare/requests`：返回分享的 ACL 快照。
 *
 * 响应是**扁平对象**，owner 会补 `type: 'share-access-state'` 后解析。
 */
function handleRequests(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: OwnerEndpointDeps,
): void {
  const shareId = url.searchParams.get("shareId") ?? "";
  const token = bearerOf(req);
  if (shareId === "" || token === "") {
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  // owner 的 requests 请求只带 `Authorization: Bearer <gatewayToken>`，不带 owner credential。
  // 认证靠 token 本身：它必须等于该 share 当前连接的 gateway token。
  // 这样既堵住「任意 Bearer 读 ACL」，又不要求 owner 发它不会发的头。
  if (!deps.tunnel.verifyGatewayToken(shareId, token)) {
    sendJson(res, 401, { error: "bad-gateway-token" });
    return;
  }
  const share = deps.stores.shares.get(shareId);
  if (share === undefined) {
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  if (share.stopped) {
    sendJson(res, 410, { error: "share-stopped" });
    return;
  }
  const now = deps.now();
  if (share.expiresAt !== undefined && share.expiresAt <= now) {
    sendJson(res, 410, { error: "share-expired" });
    return;
  }
  // 扁平 ACL 对象，不嵌套。`policy` 是 additive 字段：owner-хост читает текущую
  // политику уже существующим маршрутом (источник тот же, что у
  // `GET /__liveshare/share/policy`).
  sendJson(res, 200, {
    version: share.accessVersion,
    accessMode: share.accessMode,
    allowedSubjectIds: share.allowedSubjectIds,
    sessionMode: share.sessionMode,
    policy: share.policy,
    ...(share.allowsFork ? { allowsFork: true } : {}),
    ...(share.expiresAt === undefined
      ? {}
      : { expiresAt: new Date(share.expiresAt).toISOString() }),
  });
}

/**
 * 处理 `POST /__liveshare/share/claim`：认领分享。
 *
 * 响应 `{claimed: true}`，`claimed` 必须是布尔。
 */
function handleClaim(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: OwnerEndpointDeps,
): void {
  const shareId = url.searchParams.get("shareId") ?? "";
  const token = bearerOf(req);
  const credential = ownerCredentialOf(req);
  if (shareId === "" || token === "") {
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  const ownerId = authenticateOwner(credential, deps);
  if (ownerId === undefined) {
    sendJson(res, 401, { error: "owner-credential-required" });
    return;
  }
  // 原子 claim：并发下只有一个成功，且不会覆盖他人归属
  const outcome = deps.stores.shares.claim(shareId, ownerId, deps.now());
  if (outcome === "owned-by-another") {
    sendJson(res, 403, { error: "share-owned-by-another-owner" });
    return;
  }
  // claimed 和 already-owned 都返回 claimed: true——owner 侧只关心「这个分享归我了」
  const payload = verifyCredential(credential, deps.signingSecret, deps.now());
  sendJson(res, 200, {
    claimed: true,
    ...(payload === undefined
      ? {}
      : {
          ownerCredentialExpiresAt: new Date(payload.expiresAt).toISOString(),
        }),
  });
}

/**
 * 处理 `DELETE /__liveshare/share`：停止分享。
 *
 * 不存在的分享返回 404，owner 视为成功（幂等删除）。
 */
function handleStopShare(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: OwnerEndpointDeps,
): void {
  const shareId = url.searchParams.get("shareId") ?? "";
  const token = bearerOf(req);
  if (shareId === "" || token === "") {
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  const share = deps.stores.shares.get(shareId);
  if (share === undefined) {
    // 幂等：不存在也返回 404，owner 视为成功
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  // owner 的 DELETE 也只带 Bearer gateway token，不带 owner credential。
  // 认证靠 token 属于该 share 的当前连接；归属由 share.ownerId 保证。
  if (!deps.tunnel.verifyGatewayToken(shareId, token)) {
    sendJson(res, 403, { error: "not-share-owner" });
    return;
  }
  deps.stores.shares.stop(shareId, share.ownerId);
  deps.tunnel.disconnect(shareId);
  sendJson(res, 200, { stopped: true });
}

/**
 * 处理 `GET /__liveshare/audit`：审计。
 */
function handleAudit(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: OwnerEndpointDeps,
): void {
  const shareId = url.searchParams.get("shareId") ?? "";
  const share = deps.stores.shares.get(shareId);
  if (share === undefined) {
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  const ownerId = authenticateOwner(ownerCredentialOf(req), deps);
  if (ownerId === undefined || share.ownerId !== ownerId) {
    sendJson(res, 403, { error: "not-share-owner" });
    return;
  }
  sendJson(res, 200, { events: deps.stores.audit.listByShare(shareId) });
}

/**
 * 处理 `GET /__liveshare/owner-authorize`：渲染 owner 登录页。
 *
 * **这是堵住第三方漏洞的关键**：页面本身不签发任何秘密，
 * 只渲染一个表单，提交后由 `POST` 处理（那里要求已登录的 owner session）。
 */
function handleAuthorizePage(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: OwnerEndpointDeps,
  csrfToken: string | undefined,
  sessionOwnerId: string | undefined,
): void {
  const state = url.searchParams.get("state") ?? "";
  const challenge = url.searchParams.get("code_challenge") ?? "";
  const instance = url.searchParams.get("instance") ?? "";
  const origin = url.searchParams.get("origin") ?? "";
  if (state === "" || challenge === "" || instance === "" || origin === "") {
    sendHtml(
      res,
      400,
      renderMessage(
        "Bad authorization request",
        "The Harness host sent an incomplete request.",
      ),
    );
    return;
  }
  // 未登录时先跳登录页，登录后回到这个授权页。
  // 不这样做的话，用户会看到授权页、点 Authorize 才被拒——体验很差。
  if (sessionOwnerId === undefined) {
    const returnTo = `${url.pathname}${url.search}`;
    sendRedirect(
      res,
      302,
      `/__liveshare/owner-login?returnTo=${encodeURIComponent(returnTo)}`,
    );
    return;
  }
  const poll = url.searchParams.get("mode") === "poll";
  if (
    poll &&
    !deps.authService.beginPoll(
      { state, challenge, instance, origin, ownerId: sessionOwnerId },
      deps.now(),
    )
  ) {
    sendHtml(
      res,
      409,
      renderMessage(
        "Authorization unavailable",
        "Start a new sign-in from Harness.",
      ),
    );
    return;
  }
  sendHtml(
    res,
    200,
    renderAuthorizePage({
      state,
      challenge,
      instance,
      origin,
      poll,
      csrf: csrfToken ?? "",
    }),
  );
}

/**
 * 处理 `POST /__liveshare/owner-authorize`：签发授权码。
 *
 * **必须要求已登录的 owner session**。这是与第三方的根本区别：
 * 第三方在这里没有任何校验，任何人 POST 就能拿到码。
 */
async function handleAuthorizeSubmit(
  req: IncomingMessage,
  res: ServerResponse,
  deps: OwnerEndpointDeps,
  sessionOwnerId: string | undefined,
  csrfToken: string | undefined,
): Promise<void> {
  if (sessionOwnerId === undefined) {
    sendHtml(
      res,
      401,
      renderMessage(
        "Sign in required",
        "Sign in as an owner before authorizing a Harness host.",
      ),
    );
    return;
  }
  let form: Record<string, string>;
  try {
    form = await readForm(req, deps.maxBodyBytes);
  } catch {
    sendHtml(
      res,
      400,
      renderMessage("Bad request", "The form could not be read."),
    );
    return;
  }
  // CSRF 校验：表单必须带上 session 的 CSRF token
  const presentedCsrf = form["csrf"] ?? "";
  if (
    csrfToken === undefined ||
    presentedCsrf === "" ||
    !safeEqual(csrfToken, presentedCsrf)
  ) {
    sendHtml(
      res,
      403,
      renderMessage("Forbidden", "The form token did not match this session."),
    );
    return;
  }
  const state = form["state"] ?? "";
  const challenge = form["code_challenge"] ?? "";
  const instance = form["instance"] ?? "";
  const origin = form["origin"] ?? "";
  if (state === "" || challenge === "" || instance === "" || origin === "") {
    sendHtml(
      res,
      400,
      renderMessage("Bad request", "The form was incomplete."),
    );
    return;
  }

  if (form["mode"] === "poll") {
    const approved = deps.authService.approvePoll(
      { state, challenge, instance, origin, ownerId: sessionOwnerId },
      deps.now(),
    );
    if (!approved) {
      sendHtml(
        res,
        409,
        renderMessage(
          "Invalid or expired request",
          "Start a new sign-in from Harness.",
        ),
      );
      return;
    }
    sendHtml(
      res,
      200,
      renderMessage(
        "Authorized",
        "Return to Harness to finish signing in. You can close this tab.",
      ),
    );
    return;
  }

  const issued = deps.authService.issueCode(
    sessionOwnerId,
    challenge,
    instance,
    deps.now(),
  );
  sendHtml(
    res,
    200,
    renderAuthorizeComplete({ state, code: issued.code, origin }),
  );
}

/** 渲染消息页。 */
function renderMessage(title: string, message: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:8vh auto;padding:0 1.25rem;color:#222}
h1{font-size:1.4rem}code{background:#f2f2f2;padding:.1rem .3rem;border-radius:.2rem}</style></head>
<body><h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p></body></html>`;
}

/** 渲染授权页。 */
function renderAuthorizePage(input: {
  state: string;
  challenge: string;
  instance: string;
  origin: string;
  poll: boolean;
  csrf: string;
}): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Authorize DeepSeek Harness</title>
<style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:8vh auto;padding:0 1.25rem;color:#222}
h1{font-size:1.4rem}dl{display:grid;grid-template-columns:auto 1fr;gap:.4rem 1rem;font-size:.9rem}
dt{color:#666}dd{margin:0;font-family:ui-monospace,monospace;word-break:break-all}
button{margin-top:1.5rem;padding:.6rem 1.4rem;font-size:1rem;cursor:pointer}</style></head>
<body>
<h1>Authorize this Harness host</h1>
<p>This grants the Harness window that opened this page a relay credential, so it can publish sessions here.</p>
<dl>
  <dt>Instance</dt><dd>${escapeHtml(input.instance)}</dd>
  <dt>Origin</dt><dd>${escapeHtml(input.origin)}</dd>
</dl>
<form method="post" action="/__liveshare/owner-authorize">
  ${input.poll ? '<input type="hidden" name="mode" value="poll">' : ""}
  <input type="hidden" name="state" value="${escapeHtml(input.state)}">
  <input type="hidden" name="code_challenge" value="${escapeHtml(input.challenge)}">
  <input type="hidden" name="instance" value="${escapeHtml(input.instance)}">
  <input type="hidden" name="origin" value="${escapeHtml(input.origin)}">
  <input type="hidden" name="csrf" value="${escapeHtml(input.csrf)}">
  <button type="submit">Authorize</button>
</form>
</body></html>`;
}

/** 渲染授权完成页：把码交回 opener。 */
function renderAuthorizeComplete(input: {
  state: string;
  code: string;
  origin: string;
}): string {
  const payload = JSON.stringify({
    type: "liveshare-auth-code",
    state: input.state,
    code: input.code,
  }).replace(/</gu, "\\u003c");
  // postMessage 的 targetOrigin 必须是 **接收者（DSH opener）的 origin**。
  // 这是浏览器投递规则：消息只能投给 targetOrigin 指定的源。
  // 注意与 DSH 侧的 `messageOrigin` 区分——那个是 DSH 校验「发送者」用的，
  // 值是 relay 的 origin；这里是 relay 指定「接收者」，值是 DSH 的 origin。
  const expectedOrigin = JSON.stringify(input.origin).replace(/</gu, "\\u003c");
  // ACK 从 DSH 页面发来，event.origin 也是 DSH 的 origin
  const openerOrigin = JSON.stringify(input.origin).replace(/</gu, "\\u003c");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Authorized</title>
<style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:8vh auto;padding:0 1.25rem;color:#222}</style></head>
<body>
<h1>Authorized</h1>
<p>Handing the credential code back to the Harness window. This window closes by itself.</p>
<script>
(function () {
  var payload = ${payload};
  var target = ${expectedOrigin};
  var openerOrigin = ${openerOrigin};
  try { if (window.opener) window.opener.postMessage(payload, target); } catch (error) {}
  // ACK 来自 DSH 页面，所以 event.origin 是 **DSH 的 origin**（openerOrigin），
  // 不是 relay 自己的 origin（target）。这里必须用 openerOrigin 校验。
  window.addEventListener('message', function (event) {
    if (event.origin !== openerOrigin) return;
    if (event.source !== window.opener) return;
    var data = event.data;
    if (!data || data.type !== 'liveshare-auth-ack' || data.state !== payload.state) return;
    setTimeout(function () { window.close(); }, 150);
  });
})();
</script>
</body></html>`;
}

/** HTML 转义。 */
function escapeHtml(value: string): string {
  return value
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&#39;");
}

async function handleLoginPoll(
  req: IncomingMessage,
  res: ServerResponse,
  deps: OwnerEndpointDeps,
): Promise<void> {
  let body: unknown;
  try {
    body = await readJson(req, deps.maxBodyBytes);
  } catch (error) {
    sendJson(res, error instanceof BodyTooLargeError ? 413 : 400, {
      error: "invalid-request",
    });
    return;
  }
  if (
    !body ||
    typeof body !== "object" ||
    !("state" in body) ||
    typeof body.state !== "string" ||
    !body.state ||
    !("instanceKey" in body) ||
    typeof body.instanceKey !== "string" ||
    !body.instanceKey
  ) {
    sendJson(res, 400, { error: "invalid-request" });
    return;
  }
  const result = deps.authService.poll(
    body.state,
    body.instanceKey,
    deps.now(),
  );
  if (!result) {
    sendJson(res, 503, { error: "retry-later" });
    return;
  }
  sendJson(res, 200, result);
}

/**
 * Обработать `GET /__liveshare/share/policy`: прочитать политику шара от имени owner.
 *
 * Аутентификация — owner credential (подпись + срок + отзыв); политику может читать
 * только владелец шара. Несуществующий шар — 404, чужой — 403. `stopped`/`expired`
 * чтение не блокируют: `410` отдаёт только `PUT`, а `GET` возвращает сохранённую
 * политику любого существующего своего шара.
 */
function handleGetSharePolicy(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: OwnerEndpointDeps,
): void {
  const ownerId = authenticateOwner(ownerCredentialOf(req), deps);
  if (ownerId === undefined) {
    sendJson(res, 401, { error: "owner-credential-required" });
    return;
  }
  const shareId = url.searchParams.get("shareId") ?? "";
  if (shareId === "") {
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  const share = deps.stores.shares.get(shareId);
  if (share === undefined) {
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  if (share.ownerId !== ownerId) {
    sendJson(res, 403, { error: "not-share-owner" });
    return;
  }
  sendJson(res, 200, {
    shareId,
    policy: share.policy,
    accessVersion: share.accessVersion,
  });
}

/**
 * Обработать `PUT /__liveshare/share/policy`: сменить политику шара от имени owner.
 *
 * Порядок проверок: `401` (нет/невалиден/просрочен/отозван credential) → `404`
 * (пустой или неизвестный shareId) → `400` (невалидное тело/политика) → `403`
 * (чужой owner) → `410` (`share-stopped` / `share-expired`, только свой шар).
 * Владение перепроверяется атомарно в `setPolicyByOwner`; изменение атрибутируется
 * в аудите (`share.policy.changed`, actorKey = ownerId). Статический management-токен
 * не используется — только owner credential.
 */
async function handleSetSharePolicy(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: OwnerEndpointDeps,
): Promise<void> {
  const ownerId = authenticateOwner(ownerCredentialOf(req), deps);
  if (ownerId === undefined) {
    sendJson(res, 401, { error: "owner-credential-required" });
    return;
  }
  const shareId = url.searchParams.get("shareId") ?? "";
  if (shareId === "") {
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  let body: unknown;
  try {
    body = await readJson(req, deps.maxBodyBytes);
  } catch (error) {
    sendJson(res, error instanceof BodyTooLargeError ? 413 : 400, {
      error: "invalid-request",
    });
    return;
  }
  if (typeof body !== "object" || body === null) {
    sendJson(res, 400, { error: "invalid-request" });
    return;
  }
  const rawPolicy = (body as Record<string, unknown>)["policy"];
  const policy =
    typeof rawPolicy === "string" ? parseSharePolicy(rawPolicy) : undefined;
  if (policy === undefined) {
    sendJson(res, 400, { error: "invalid-policy" });
    return;
  }
  const share = deps.stores.shares.get(shareId);
  if (share === undefined) {
    sendJson(res, 404, { error: "share-not-found" });
    return;
  }
  // Владение — до stopped/expired: чужой owner не должен узнавать статус чужого шара.
  if (share.ownerId !== ownerId) {
    sendJson(res, 403, { error: "not-share-owner" });
    return;
  }
  if (share.stopped) {
    sendJson(res, 410, { error: "share-stopped" });
    return;
  }
  if (share.expiresAt !== undefined && share.expiresAt <= deps.now()) {
    sendJson(res, 410, { error: "share-expired" });
    return;
  }
  if (!deps.stores.shares.setPolicyByOwner(shareId, ownerId, policy)) {
    // Гонка: шар удалён или переприсвоен между get() и UPDATE — не отдаём 200 и не пишем аудит.
    const current = deps.stores.shares.get(shareId);
    if (current === undefined) {
      sendJson(res, 404, { error: "share-not-found" });
      return;
    }
    sendJson(res, 403, { error: "not-share-owner" });
    return;
  }
  const updated = deps.stores.shares.get(shareId);
  deps.stores.audit.record({
    at: deps.now(),
    event: "share.policy.changed",
    shareId,
    ownerId,
    actorKey: ownerId,
    outcome: "ok",
    detail: `policy=${policy}`,
  });
  sendJson(res, 200, {
    shareId,
    policy,
    accessVersion: updated?.accessVersion ?? share.accessVersion + 1,
  });
}

/**
 * 路由 owner 端点。
 * @param req - 请求。
 * @param res - 响应。
 * @param url - 请求 URL。
 * @param deps - 依赖。
 * @param sessionOwnerId - 当前 owner session 的 ownerId（未登录时 undefined）。
 * @returns 是否已处理。
 */
export async function routeOwnerEndpoint(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: OwnerEndpointDeps,
  sessionOwnerId: string | undefined,
  csrfToken: string | undefined,
): Promise<Handled> {
  const path = url.pathname;
  const method = req.method ?? "GET";

  if (path === "/__liveshare/owner-login-poll") {
    if (method === "POST") await handleLoginPoll(req, res, deps);
    else sendText(res, 405, "method not allowed");
    return true;
  }

  if (path === "/__liveshare/owner-credential") {
    if (method === "GET") {
      handleCredentialProbe(req, res, deps);
      return true;
    }
    if (method === "POST") {
      await handleCredentialRedeem(req, res, deps);
      return true;
    }
    sendText(res, 405, "method not allowed");
    return true;
  }

  if (path === "/__liveshare/owner-authorize") {
    if (method === "GET") {
      handleAuthorizePage(req, res, url, deps, csrfToken, sessionOwnerId);
      return true;
    }
    if (method === "POST") {
      await handleAuthorizeSubmit(req, res, deps, sessionOwnerId, csrfToken);
      return true;
    }
    sendText(res, 405, "method not allowed");
    return true;
  }

  if (path === "/__liveshare/requests") {
    if (method !== "GET") {
      sendText(res, 405, "method not allowed");
      return true;
    }
    handleRequests(req, res, url, deps);
    return true;
  }

  if (path === "/__liveshare/share/claim") {
    if (method !== "POST") {
      sendText(res, 405, "method not allowed");
      return true;
    }
    handleClaim(req, res, url, deps);
    return true;
  }

  if (path === "/__liveshare/share/policy") {
    if (method === "GET") {
      handleGetSharePolicy(req, res, url, deps);
      return true;
    }
    if (method === "PUT") {
      await handleSetSharePolicy(req, res, url, deps);
      return true;
    }
    sendText(res, 405, "method not allowed");
    return true;
  }

  if (path === "/__liveshare/share") {
    if (method !== "DELETE") {
      sendText(res, 405, "method not allowed");
      return true;
    }
    handleStopShare(req, res, url, deps);
    return true;
  }

  if (path === "/__liveshare/audit") {
    if (method !== "GET") {
      sendText(res, 405, "method not allowed");
      return true;
    }
    handleAudit(req, res, url, deps);
    return true;
  }

  return false;
}
