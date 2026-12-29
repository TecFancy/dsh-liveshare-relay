/**
 * Relay 主入口：组装配置、存储、认证、隧道，启动 HTTP + WebSocket 服务。
 */

import { createServer, type Server } from "node:http";
import { readFileSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { WebSocketServer, type WebSocket } from "ws";
import { loadConfig, ConfigError, type RelayConfig } from "./config/index.js";
import {
  openStores,
  hashToken,
  type ShareRegistrationResult,
  type Stores,
} from "./store/index.js";
import { UserDirectory, UsersFileError } from "./auth/users.js";
import { bootstrapUsersFromYaml } from "./auth/import.js";
import { buildAuthRegistry } from "./auth/providers/index.js";
import type { AuthRegistry } from "./auth/providers/registry.js";
import { createLogger, type Logger } from "./log/index.js";
import { AdminService } from "./admin/service.js";
import { routeAdmin, type AdminDeps } from "./admin/endpoints.js";
import { routeRegister, type RegisterDeps } from "./admin/register.js";
import { routeAdminUi } from "./admin/ui/routes.js";
import type { AdminUiDeps } from "./admin/ui/session.js";
import { routeProfile, type ProfileDeps } from "./admin/profile.js";
import { SessionService } from "./auth/session.js";
import {
  RELAY_IDENTITY_PROVIDER,
  RELAY_IDENTITY_TENANT,
} from "./auth/identity.js";
import { RateLimiter } from "./auth/rate-limit.js";
import {
  sendJson,
  sendText,
  requestUrl,
  isSecureRequest,
} from "./http/index.js";
import { OwnerAuthService } from "./owner/auth-code.js";
import { authenticateCredential } from "./auth/credential.js";
import { TunnelManager } from "./owner/tunnel.js";
import {
  parseRegistration,
  RegistrationRejected,
} from "./owner/registration.js";
import {
  routeOwnerEndpoint,
  type OwnerEndpointDeps,
} from "./owner/endpoints.js";
import {
  currentOwnerId,
  ensureOwnerRecord,
  handleLoginPage,
  handleLoginSubmit,
  handleLogout,
  type LoginDeps,
} from "./owner/login.js";
import { handleViewerPage, handleViewerAsset } from "./viewer/page.js";
import { handleViewerRpc } from "./viewer/rpc.js";
import { effectiveWatchOnly } from "./viewer/policy.js";
import { StreamTracker } from "./viewer/streams.js";
import { AssetCache } from "./viewer/cache.js";
import { checkAccess, statusForReason } from "./viewer/access.js";
import { handleViewerContext, type ViewerPrincipal } from "./viewer/context.js";
import {
  handleShareDirectory,
  redirectToViewerLogin,
} from "./viewer/directory.js";
import {
  handleViewerLoginPage,
  handleViewerLoginSubmit,
  type ViewerLoginDeps,
} from "./viewer/login.js";
import { safeReturnTo } from "./auth/redirect.js";
import { COOKIE_NAMES, buildSetCookie, readCookie } from "./auth/session.js";

/**
 * relay 构建标识（`/health` 的 `release_id`）。
 *
 * DSH viewer 页面读它显示 relay 版本；优先环境变量，其次读 script 旁边的 package.json
 * （源码树和部署目录都成立），读不到就退回 0.0.0——它只用于展示，不影响运行。
 */
const RELEASE_ID: string = (() => {
  const override = process.env["RELAY_RELEASE_ID"];
  if (override !== undefined && override !== "") return override;
  try {
    const pkg = JSON.parse(
      readFileSync(new URL("../package.json", import.meta.url), "utf8"),
    ) as {
      version?: unknown;
    };
    if (typeof pkg.version === "string" && pkg.version !== "")
      return pkg.version;
  } catch {
    // package.json 不在预期位置也照常启动
  }
  return "0.0.0";
})();

/** 运行中的 Relay 实例。 */
export interface Relay {
  readonly config: RelayConfig;
  readonly stores: Stores;
  readonly users: UserDirectory;
  readonly auth: AuthRegistry;
  readonly logger: Logger;
  readonly sessions: SessionService;
  /** 登录限速器；暴露出来是为了让下面的定时清理能 prune 掉过期桶。 */
  readonly limiter: RateLimiter;
  /** 限速器 отклонённых watch-only кадров; тоже чистится по таймеру. */
  readonly denyLimiter: RateLimiter;
  readonly authService: OwnerAuthService;
  readonly tunnel: TunnelManager;
  readonly streams: StreamTracker;
  readonly server: Server;
  listen(): Promise<{ host: string; port: number }>;
  close(): Promise<void>;
}

/**
 * 当前页面绑定的分享 id。
 *
 * HTML 里的资源地址是相对路径（`./assets/…`、`plugins/??…`），浏览器请求子资源时不会
 * 带 `?shareId=`。页面响应把这枚 cookie 绑到当前分享上，子资源请求靠它解析 shareId。
 * 它只是「这一页是哪个分享」的提示：ACL 仍按 viewer session 逐请求校验，伪造它只能读到
 * 本来就有权访问的分享。
 */
const VIEWER_SHARE_COOKIE = "relay_viewer_share";

/**
 * 从查询串里摘掉 relay 自己的 `shareId` 参数，其余字节原样保留。
 *
 * 插件 bundle 的模块列表就在查询串里（`??pkg/client.js&rev=…`），不能经
 * `URLSearchParams` 重新编码，否则 owner 侧按 `pathname + search` 查 bundle 会查不到。
 * @param search - 原始查询串（含前导 `?`，可为空）。
 * @returns 去掉 `shareId` 后的查询串，没有剩余参数时为空串。
 */
function stripShareParam(search: string): string {
  if (search === "") return "";
  const body = search.startsWith("?") ? search.slice(1) : search;
  const kept = body.split("&").filter((pair) => !pair.startsWith("shareId="));
  return kept.length === 0 ? "" : `?${kept.join("&")}`;
}

/**
 * owner 侧要的页面相对资源路径：pathname 去掉前导斜杠，拼上原查询串（去掉 shareId）。
 *
 * owner 的 `readViewerAsset` 明确接收「包含 query 的页面相对路径」：插件 bundle 的
 * 模块列表与 `rev` 都在 query 里，丢了它只能拿到 404。
 * @param url - 访客请求的 URL。
 * @returns 转发给 owner 的路径。
 */
function viewerAssetPath(url: URL): string {
  return url.pathname.replace(/^\/+/, "") + stripShareParam(url.search);
}

/**
 * 创建一个 Relay 实例（不启动监听）。
 * @param config - 已校验的配置。
 * @returns Relay 实例。
 */
export function createRelay(config: RelayConfig): Relay {
  const logger = createLogger(config.log);
  const stores = openStores(config.databasePath);
  // users.yaml доливается на каждом старте: новые пользователи добавляются,
  // существующие (в том числе мягко удалённые в панели) не перетираются.
  bootstrapUsersFromYaml(stores.users, config.usersFile, Date.now(), logger);
  const users = new UserDirectory(stores.users);
  const auth = buildAuthRegistry(users, config.authProviders);
  const sessions = new SessionService(stores.sessions, config.sessionTtlMs);
  const loginLimiter = new RateLimiter(
    config.loginMaxAttempts,
    config.loginWindowMs,
  );
  // Лимит на флуд отклонёнными кадрами: watch-only зритель не должен заливать релей
  // бесконечными отказами. Отдельный от логин-лимитера бакет.
  const denyLimiter = new RateLimiter(
    config.deniedFrameMaxAttempts,
    config.deniedFrameWindowMs,
  );
  const tunnel = new TunnelManager(logger);
  const streams = new StreamTracker(
    config.streamIdleTtlMs,
    config.maxStreamsPerViewer,
    config.maxStreamsPerShare,
  );
  const assetCache = new AssetCache(
    config.assetCacheMaxBytes,
    config.assetCacheEntryMaxBytes,
  );
  const authService = new OwnerAuthService(
    stores.authCodes,
    stores.owners,
    config.signingSecret,
    config.ownerAuthCodeTtlMs,
    config.ownerCredentialTtlMs,
  );

  const now = (): number => Date.now();

  const loginDeps: LoginDeps = {
    users,
    auth,
    sessions,
    limiter: loginLimiter,
    trustProxy: config.trustProxy,
    publicUrl: config.publicUrl,
    now,
  };

  const viewerLoginDeps: ViewerLoginDeps = {
    users,
    auth,
    sessions,
    limiter: loginLimiter,
    trustProxy: config.trustProxy,
    publicUrl: config.publicUrl,
    now,
  };

  const ownerDeps: OwnerEndpointDeps = {
    stores,
    authService,
    tunnel,
    signingSecret: config.signingSecret,
    maxBodyBytes: config.maxRequestBodyBytes,
    now,
  };

  const adminService = new AdminService({
    users: stores.users,
    shares: stores.shares,
    audit: stores.audit,
    invites: stores.invites,
    sessions,
    publicUrl: config.publicUrl,
    inviteTtlMs: config.inviteTtlMs,
    now,
  });
  const adminDeps: AdminDeps = {
    service: adminService,
    audit: stores.audit,
    limiter: loginLimiter,
    token: config.adminToken,
    localhostOnly: config.adminLocalhostOnly,
    trustProxy: config.trustProxy,
    maxBodyBytes: config.maxRequestBodyBytes,
    now,
  };
  // Веб-панель администратора (§7): отдельный контур со входом по роли `admin`;
  // при `RELAY_ADMIN_UI_ENABLED=false` маршруты не обрабатываются (общий 404).
  const adminUiDeps: AdminUiDeps = {
    enabled: config.adminUiEnabled,
    service: adminService,
    users: stores.users,
    audit: stores.audit,
    auth,
    sessions,
    limiter: loginLimiter,
    trustProxy: config.trustProxy,
    publicUrl: config.publicUrl,
    maxBodyBytes: config.maxRequestBodyBytes,
    now,
  };
  // Регистрация по приглашению (§4): анонимная страница со одноразовым токеном.
  const registerDeps: RegisterDeps = {
    service: adminService,
    sessions,
    trustProxy: config.trustProxy,
    publicUrl: config.publicUrl,
    maxBodyBytes: config.maxRequestBodyBytes,
    now,
  };
  // Профиль (§6): самообслуживание любого веб-сеанса; `users` — хранилище, а не
  // `UserDirectory`: роли меняются мимо guard'а админ-сервиса (§6.2).
  const profileDeps: ProfileDeps = {
    users: stores.users,
    auth,
    sessions,
    limiter: loginLimiter,
    audit: stores.audit,
    trustProxy: config.trustProxy,
    publicUrl: config.publicUrl,
    maxBodyBytes: config.maxRequestBodyBytes,
    now,
  };

  const server = createServer((req, res) => {
    void handleRequest(req, res).catch((error: unknown) => {
      if (res.headersSent) {
        res.end();
        return;
      }
      const message = error instanceof Error ? error.message : String(error);
      sendText(res, 500, `relay error: ${message}`);
    });
  });

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: config.maxWebSocketPayloadBytes,
  });

  server.on("upgrade", (req, socket, head) => {
    const url = requestUrl(req);
    if (url.pathname !== "/__tunnel_gateway__") {
      // 拒绝必须在 101 之前用 HTTP 状态码给出，否则 owner 会无限重连
      socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }

    let registration;
    try {
      registration = parseRegistration(url);
    } catch (error) {
      const status = error instanceof RegistrationRejected ? error.status : 400;
      const message =
        error instanceof Error ? error.message : "bad registration";
      socket.write(
        `HTTP/1.1 ${String(status)} ${statusText(status)}\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: ${String(Buffer.byteLength(message))}\r\n\r\n${message}`,
      );
      socket.destroy();
      return;
    }

    // 认证：Bearer gateway token 必须存在
    const authHeader = req.headers["authorization"];
    const authValue = Array.isArray(authHeader) ? authHeader[0] : authHeader;
    const tokenMatch =
      authValue === undefined ? null : /^Bearer (.+)$/u.exec(authValue.trim());
    const gatewayToken = tokenMatch?.[1] ?? "";
    if (gatewayToken === "") {
      socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }

    // owner credential 必须有效——否则任何人都能用任意 Bearer 注册隧道
    const credentialHeader = req.headers["x-liveshare-owner-credential"];
    const credential =
      (Array.isArray(credentialHeader)
        ? credentialHeader[0]
        : credentialHeader) ?? "";
    const authResult = authenticateCredential(
      credential,
      config.signingSecret,
      stores.owners,
      hashToken,
      now(),
    );
    if (!authResult.ok) {
      socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }

    // 分享归属校验：这个 owner 必须拥有该分享
    const existingShare = stores.shares.get(registration.shareId);
    if (
      existingShare !== undefined &&
      existingShare.ownerId !== authResult.ownerId
    ) {
      socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws: WebSocket) => {
      tunnel.register(ws, registration, gatewayToken);
      // 注册时补全分享记录（claim 可能只创建了占位）。
      // 已停止的分享不能被重连复活：stop 是终态，owner 重新分享会拿到新的 shareId。
      // Поля `stopped` и `created_at` принадлежат релею: `saveRegistration` их не
      // принимает и при обновлении не трогает, поэтому stop не отменяется
      // реконнектом, а createdAt остаётся временем первого создания шара.
      const owner = stores.owners.get(authResult.ownerId);
      let saved: ShareRegistrationResult | undefined;
      if (owner !== undefined) {
        // Политика — не факт сессии, а решение владельца на релее: DSH её в
        // регистрации не передаёт (registration-url.ts), поэтому отсутствие
        // параметра означает «не менять». Иначе перезапуск DSH или реконнект
        // туннеля молча возвращал бы watch-only в interactive (fail-open).
        // Чтение и запись — одной транзакцией: `share set-policy` из CLI и
        // админ-API работают в другом процессе и успевают изменить строку между
        // `get` и `update`, теряя свою правку при реконнекте.
        try {
          saved = stores.shares.saveRegistration(
            {
              shareId: registration.shareId,
              ownerId: authResult.ownerId,
              sessionId: registration.sessionId,
              sessionTitle: registration.sessionTitle,
              accessMode: registration.accessMode,
              sessionMode: registration.sessionMode,
              allowsFork: registration.allowsFork,
              allowedSubjectIds: registration.allowedSubjectIds,
              expiresAt:
                registration.expiresAt === undefined
                  ? undefined
                  : Date.parse(registration.expiresAt),
              ownerDisplayName: registration.ownerDisplayName,
              dshVersion: registration.dshVersion,
            },
            registration.policy,
            now(),
          );
        } catch (error) {
          // Гонка за чужой shareId между 403-проверкой и апгрейдом (или ошибка
          // БД): ронять процесс из колбэка апгрейда нельзя — закрываем сокет.
          logger.error(
            "owner.register.failed",
            error instanceof Error ? error.message : String(error),
            { shareId: registration.shareId },
          );
          ws.close();
          return;
        }
      }
      // Явное изменение политики регистрацией — в аудит: без этого смена
      // политики по ходу реконнекта остаётся невидимой (как был сброс).
      if (
        saved !== undefined &&
        saved.previousPolicy !== undefined &&
        saved.previousPolicy !== saved.policy
      ) {
        stores.audit.record({
          at: now(),
          event: "share.policy.changed",
          shareId: registration.shareId,
          ownerId: authResult.ownerId,
          actorKey: authResult.ownerId,
          outcome: "ok",
          detail: `policy=${saved.policy} via=register`,
        });
      }
      // owner 重连意味着它可能刚升级过：index 文档和 bundle 哈希都会变，
      // 继续用旧缓存会让页面引用已经不存在的老资源。
      assetCache.clearShare(registration.shareId);
      stores.audit.record({
        at: now(),
        event: "owner.registered",
        shareId: registration.shareId,
        ownerId: authResult.ownerId,
        outcome: "ok",
        detail: `session=${registration.sessionId}`,
      });
    });
  });

  async function handleRequest(
    req: import("node:http").IncomingMessage,
    res: import("node:http").ServerResponse,
  ): Promise<void> {
    const url = requestUrl(req);
    const path = url.pathname;

    // 健康检查：不需要认证
    if (path === "/__liveshare/health" || path === "/health") {
      // release_id 是 DSH viewer 页面读取的构建标识（reader 会显示 relay 版本）；
      // 读 package.json 的 version，部署目录和源码树里都成立。
      // database 是探针：DB 不可用时 /health 仍然 200，但字段会如实报告。
      let database = "ok";
      try {
        stores.db.prepare("SELECT 1").get();
      } catch {
        database = "error";
      }
      sendJson(res, 200, {
        ok: true,
        version: RELEASE_ID,
        protocolVersion: 1,
        release_id: RELEASE_ID,
        database,
      });
      return;
    }

    // админ-контур: отдельная аутентификация по специальному токену
    if (await routeAdmin(req, res, url, adminDeps)) return;

    // Веб-панель администратора: свой вход по роли `admin`, cookie
    // `relay_admin_session`; `RELAY_ADMIN_UI_ENABLED=false` → 404 для всех (§1.2).
    if (await routeAdminUi(req, res, url, adminUiDeps)) return;

    // Регистрация по приглашению и профиль (§4, §6): до owner/viewer-веток, чтобы
    // токен приглашения и сеанс профиля не зависели от `shareId` в запросе.
    // Профиль не закрыт `RELAY_ADMIN_UI_ENABLED`: это самообслуживание, а не панель.
    if (await routeRegister(req, res, url, registerDeps)) return;
    if (await routeProfile(req, res, url, profileDeps)) return;

    // owner 登录
    if (path === "/__liveshare/owner-login") {
      if (req.method === "GET") {
        handleLoginPage(req, res, url, loginDeps);
        return;
      }
      if (req.method === "POST") {
        await handleLoginSubmit(
          req,
          res,
          loginDeps,
          config.maxRequestBodyBytes,
        );
        return;
      }
      sendText(res, 405, "method not allowed");
      return;
    }
    if (path === "/__liveshare/owner-logout" && req.method === "POST") {
      handleLogout(req, res, loginDeps);
      return;
    }

    // viewer 登录
    if (path === "/__liveshare/viewer-login") {
      if (req.method === "GET") {
        handleViewerLoginPage(req, res, url, viewerLoginDeps);
        return;
      }
      if (req.method === "POST") {
        await handleViewerLoginSubmit(
          req,
          res,
          viewerLoginDeps,
          config.maxRequestBodyBytes,
        );
        return;
      }
      sendText(res, 405, "method not allowed");
      return;
    }

    // DSH viewer 客户端的「重新登录」入口。
    // 客户端只知道 `/__liveshare/auth/start`（viewer-session-plugin.ts 拼出的地址），
    // relay 的登录页在 `/__liveshare/viewer-login`；这里只做一次带 returnTo 的跳转。
    if (path === "/__liveshare/auth/start") {
      if (req.method !== "GET") {
        sendText(res, 405, "method not allowed");
        return;
      }
      const returnTo = safeReturnTo(url.searchParams.get("returnTo") ?? "/");
      res.writeHead(302, {
        location: `/__liveshare/viewer-login?returnTo=${encodeURIComponent(returnTo)}`,
        "cache-control": "no-store",
      });
      res.end();
      return;
    }

    // owner 协议端点
    // 先确保 owner 记录存在（授权码和分享的外键目标），再交给端点处理
    const sessionUserId = currentOwnerId(req, loginDeps);
    const sessionOwnerId =
      sessionUserId === undefined
        ? undefined
        : ensureOwnerRecord(sessionUserId, {
            ...loginDeps,
            owners: stores.owners,
          });
    // CSRF token 从 owner session 取，用于授权表单校验
    const ownerSessionToken = readCookie(
      req.headers.cookie,
      COOKIE_NAMES.owner,
    );
    const ownerSessionRecord =
      ownerSessionToken === ""
        ? undefined
        : sessions.verify(ownerSessionToken, "owner", now());
    if (
      await routeOwnerEndpoint(
        req,
        res,
        url,
        ownerDeps,
        sessionOwnerId,
        ownerSessionRecord?.csrfToken,
      )
    )
      return;

    // viewer 路由
    if (await routeViewer(req, res, url)) return;

    sendText(res, 404, "not found");
  }

  /**
   * viewer 路由：页面、资源、RPC。
   *
   * 每个请求都重新检查 session 和 ACL，不缓存——owner 撤销访客后必须立即生效。
   */
  async function routeViewer(
    req: import("node:http").IncomingMessage,
    res: import("node:http").ServerResponse,
    url: URL,
  ): Promise<boolean> {
    const path = url.pathname;

    // 分享目录：`/` 且不带 shareId 时展示当前账号自己的分享。
    // DSH viewer 的「回到分享列表」和品牌链接都指向它；不能落到页面绑定 cookie 的
    // 分支，否则会绕回同一个分享。必须在 cookie 兜底之前处理。
    if (
      (path === "/" || path === "/index.html") &&
      (url.searchParams.get("shareId") ?? "") === ""
    ) {
      const principal = viewerPrincipalOf(req);
      if (principal === undefined) {
        redirectToViewerLogin(res);
        return true;
      }
      handleShareDirectory(
        req,
        res,
        { ownerId: principal.userId, displayName: principal.displayName },
        {
          sharesOf: (ownerId) => stores.shares.listByOwner(ownerId),
          onlineOf: (id) => tunnel.registrationOf(id) !== undefined,
          now,
        },
      );
      return true;
    }

    // viewer 上下文：页面状态（mode、原因、分享者/读者身份）的唯一来源。
    // 必须排在页面/资源兜底之前，否则会被当成一个不存在的前端资源答 404，
    // 而 DSH 客户端把 404 显示成「链接无效」。
    if (path === "/__liveshare/context") {
      const principal = viewerPrincipalOf(req);
      if (principal === undefined) {
        // 401 而不是 302：客户端 fetch 会跟随 302，跟随后的登录页 HTML 解析失败，
        // 会被它判成「服务不可用」而不是「需要重新登录」。
        sendJson(res, 401, { error: "sign-in-expired" });
        return true;
      }
      handleViewerContext(req, res, url, principal, {
        shareOf: (id) => stores.shares.get(id),
        ownerOf: (ownerId) => stores.owners.get(ownerId),
        // 每次都重算：owner 掉线后页面必须立刻读到离线
        onlineOf: (id) => tunnel.registrationOf(id) !== undefined,
        registrationOf: (id) => {
          const registration = tunnel.registrationOf(id);
          return registration === undefined
            ? undefined
            : {
                ownerDisplayName: registration.ownerDisplayName,
                dshVersion: registration.dshVersion,
              };
        },
        // capability читаем на каждый запрос: смена роли применяется без перелогина
        canInteractOf: (userId) => users.capabilitiesOf(userId).canInteract,
        now,
      });
      return true;
    }

    // 访客 RPC
    if (path === "/__share/rpc") {
      if (req.method !== "POST") {
        sendText(res, 405, "method not allowed");
        return true;
      }
      const shareId = url.searchParams.get("shareId") ?? "";
      const principal = viewerPrincipalOf(req);
      if (principal === undefined) {
        sendJson(res, 401, { error: "sign-in-expired" });
        return true;
      }
      const actor = principal.actor;
      const access = checkAccess(stores.shares.get(shareId), actor, now());
      if (!access.ok) {
        sendJson(res, statusForReason(access.reason), { error: access.reason });
        return true;
      }
      // Политика применяется на релее: шар в watch-only ИЛИ пользователь без
      // canInteract (роль watch-only/banned) → интерактивные каналы дропаются.
      // Снимок пересчитывается внутри обработчика, уже после чтения тела: пока
      // тело читалось (await), политику могли переключить из CLI/админ-API, и
      // решение по старому снимку пропустило бы (или отклонило) кадр неверно.
      await handleViewerRpc(req, res, shareId, actor, {
        tunnel,
        maxBodyBytes: config.maxRequestBodyBytes,
        streams,
        now,
        policyNow: () => {
          // Читатель тоже перепроверяется: пока читалось тело, зрителя могли
          // забанить/отключить/удалить или погасить его сессию. Одного
          // `watchOnly` тут мало — он дропает только интерактив, а `canView`
          // у забаненного уже нет, поэтому read-only вызовы (`/api/session/state`)
          // иначе ушли бы владельцу после отзыва.
          const current = viewerPrincipalOf(req);
          if (current === undefined) return undefined;
          // Сессия обязана указывать на того же пользователя, от имени которого
          // уже посчитан `actor`: ACL ниже проверяется именно для `actor`.
          if (current.userId !== principal.userId) return undefined;
          const fresh = checkAccess(stores.shares.get(shareId), actor, now());
          if (!fresh.ok) return undefined;
          return {
            policy: fresh.share.policy,
            watchOnly: effectiveWatchOnly(
              fresh.share.policy,
              users.capabilitiesOf(current.userId).canInteract,
            ),
          };
        },
        audit: stores.audit,
        denyLimiter,
      });
      return true;
    }

    // 访客页面与资源
    const queryShareId = url.searchParams.get("shareId") ?? "";
    // 子资源请求不带 shareId：用页面加载时绑定的 cookie 解析。页面本身的请求总带
    // shareId，会刷新这枚 cookie。
    const shareId =
      queryShareId === ""
        ? readCookie(req.headers.cookie, VIEWER_SHARE_COOKIE)
        : queryShareId;
    if (shareId === "") return false;

    const principal = viewerPrincipalOf(req);
    if (principal === undefined) {
      // 未登录：跳转到登录页
      const returnTo = encodeURIComponent(
        `${path}?shareId=${encodeURIComponent(shareId)}`,
      );
      res.writeHead(302, {
        location: `/__liveshare/viewer-login?returnTo=${returnTo}`,
        "cache-control": "no-store",
      });
      res.end();
      return true;
    }
    const actor = principal.actor;

    const access = checkAccess(stores.shares.get(shareId), actor, now());
    if (!access.ok) {
      sendText(res, statusForReason(access.reason), access.reason);
      return true;
    }

    // 页面提示与服务端过滤用同一个判定（与 __share/rpc 分支一致）：不能出现
    // 「页面说能发、rpc 把请求丢掉」或者反过来。
    const watchOnly = effectiveWatchOnly(
      access.share.policy,
      users.capabilitiesOf(principal.userId).canInteract,
    );

    const pageDeps = {
      tunnel,
      basePath: "",
      readTimeoutMs: 25_000,
      cache: assetCache,
      now,
    };

    if (path === "/" || path === "/index.html") {
      // 页面里的资源是相对路径，子资源请求不会再带 shareId；把当前分享绑到 cookie 上。
      // 每次页面加载都刷新，浏览器里残留的旧分享会被这一页覆盖。
      if (queryShareId !== "") {
        res.setHeader(
          "set-cookie",
          buildSetCookie(VIEWER_SHARE_COOKIE, queryShareId, {
            maxAgeSeconds: Math.floor(config.sessionTtlMs / 1000),
            secure: isSecureRequest(req, config.trustProxy, config.publicUrl),
          }),
        );
      }
      // sessionId 从 owner 的注册信息取，页面用它打开正确的会话
      const registration = tunnel.registrationOf(shareId);
      await handleViewerPage(
        req,
        res,
        shareId,
        registration?.sessionId ?? "",
        actor,
        { policy: access.share.policy, watchOnly },
        pageDeps,
      );
      return true;
    }

    // 资源路径：pathname + 原查询串（插件 bundle 的模块列表在 query 里），只去掉 relay 自己的 shareId
    const assetPath = viewerAssetPath(url);
    if (assetPath !== "") {
      await handleViewerAsset(req, res, shareId, assetPath, actor, pageDeps);
      return true;
    }

    return false;
  }

  /**
   * 从 viewer session 构造读者身份和展示名。
   *
   * 身份由 relay 构造，绝不来自请求体——这是防身份冒用的关键；展示名只给页面用，
   * 不参与任何授权判断。
   */
  function viewerPrincipalOf(
    req: import("node:http").IncomingMessage,
  ): ViewerPrincipal | undefined {
    const token = readCookie(req.headers.cookie, COOKIE_NAMES.viewer);
    if (token === "") return undefined;
    const record = sessions.verify(token, "viewer", now());
    if (record === undefined) return undefined;
    const user = users.find(record.userId);
    if (user === undefined) return undefined;
    // Аккаунт могли отключить, забанить или удалить уже после логина, а сессия
    // живёт в БД до TTL: право смотреть проверяем на каждом запросе. disable и
    // delete к тому же гасят сессии (UserStore.updateProfile / delete), но роль
    // `banned` сессии не трогает — её ловит именно эта проверка.
    if (!users.capabilitiesOf(user.userId).canView) return undefined;
    return {
      actor: {
        providerId: RELAY_IDENTITY_PROVIDER,
        tenantId: RELAY_IDENTITY_TENANT,
        subjectId: user.subjectId,
      },
      displayName: user.displayName,
      userId: user.userId,
    };
  }

  return {
    config,
    stores,
    users,
    auth,
    logger,
    sessions,
    limiter: loginLimiter,
    denyLimiter,
    authService,
    tunnel,
    streams,
    server,
    listen() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(config.port, config.host, () => {
          server.removeListener("error", reject);
          resolve({ host: config.host, port: config.port });
        });
      });
    },
    close() {
      return new Promise((resolve, reject) => {
        tunnel.closeAll();
        wss.close();
        server.close((error) => {
          stores.db.close();
          if (error !== undefined) reject(error);
          else resolve();
        });
      });
    },
  };
}

function statusText(status: number): string {
  switch (status) {
    case 400:
      return "Bad Request";
    case 401:
      return "Unauthorized";
    case 403:
      return "Forbidden";
    case 404:
      return "Not Found";
    case 426:
      return "Upgrade Required";
    default:
      return "Error";
  }
}

/** 进程入口。 */
/**
 * 启动 relay：读配置、开数据库、监听 HTTP/WS，直到收到 SIGTERM/SIGINT。
 *
 * 导出是为了让包内的 CLI 包装（bin/relay.js）显式调用；直接 `node lib/main.js`
 * 运行时下面的守卫会自动调用一次。
 */
export async function main(): Promise<void> {
  let config: RelayConfig;
  try {
    config = loadConfig();
  } catch (error) {
    if (error instanceof ConfigError) {
      // `process.exit()` оборвал бы процесс до слива stderr в pipe.
      process.stderr.write(`relay: configuration error: ${error.message}\n`);
      process.exitCode = 1;
      return;
    }
    throw error;
  }

  let relay: Relay;
  try {
    relay = createRelay(config);
  } catch (error) {
    if (error instanceof UsersFileError) {
      process.stderr.write(`relay: users file error: ${error.message}\n`);
      process.exitCode = 1;
      return;
    }
    throw error;
  }

  const { host, port } = await relay.listen();
  relay.logger.info("relay.listening", `http://${host}:${String(port)}`);
  if (!config.publicUrl.startsWith("https://")) {
    relay.logger.warn(
      "relay.insecure-cookies",
      "RELAY_PUBLIC_URL is not https, so session cookies are issued without the Secure flag",
    );
  }

  // 定期清理：过期 session、授权码、限速空桶、审计保留期。
  // 不清理会让内存和数据库无限增长——第三方 relay 的 shares.json 就是这么烂掉的。
  const pruneTimer = setInterval(() => {
    const now = Date.now();
    relay.sessions.prune(now);
    relay.limiter.prune(now);
    relay.denyLimiter.prune(now);
    relay.authService.prune(now);
    relay.stores.sessions.prune(now);
    // Терминальные приглашения живут ограниченный срок (история в панели), но не вечно.
    relay.stores.invites.prune(now);
    relay.stores.audit.prune(now - 90 * 24 * 3600_000);
    // 空闲超时的流：通过 RPC 通知 owner 取消，而不是 tunnel.cancel。
    // tunnel.cancel 取消的是 pending 请求（按 tunnel 自己的 id 编号），
    // 和 stream id 是两套编号，混用会取消掉无关的请求。
    // 必须用开这条流的原 actor：owner 的 stream-cancel 校验 sameActor，
    // 用 relay 自己的合成身份发会被拒绝（viewer-dispatch.ts）。
    for (const expired of relay.streams.prune(now)) {
      void relay.tunnel
        .forward(
          expired.shareId,
          { op: "stream-cancel", id: expired.id },
          expired.actor ?? {
            providerId: RELAY_IDENTITY_PROVIDER,
            tenantId: RELAY_IDENTITY_TENANT,
            subjectId: "relay-pruner",
          },
        )
        .catch(() => {
          // owner 可能已断线；流已经从本地跟踪里移除，不需要重试
        });
    }
  }, 60_000);
  pruneTimer.unref();

  const shutdown = (signal: string): void => {
    relay.logger.info("relay.shutdown", `received ${signal}`);
    clearInterval(pruneTimer);
    void relay.close().then(() => {
      // Код, а не exit(): всё, что успело попасть в stdout/stderr, должно слиться.
      process.exitCode = 0;
    });
  };
  process.on("SIGTERM", () => {
    shutdown("SIGTERM");
  });
  process.on("SIGINT", () => {
    shutdown("SIGINT");
  });
}

/**
 * 判断本模块是否被当作进程入口直接运行。
 *
 * 不能拿 `import.meta.url` 和 `` `file://${process.argv[1]}` `` 直接比字符串：
 * Node 的 ESM loader 会把符号链接解析成真实路径，而 `argv[1]` 保留调用时的路径，
 * 于是「装到 /opt 再 symlink 到 lib/main.js」这种常规部署下守卫静默失效、进程以
 * 退出码 0 结束（systemd 上看不出错，只会无限重启）。路径里带空格或非 ASCII 时，
 * 手工拼 `file://` 也会失配。这里统一走 `realpathSync` + `pathToFileURL`。
 * @returns 是否应调用 {@link main}。
 */
function isEntryPoint(): boolean {
  const entry = process.argv[1];
  if (entry === undefined || entry === "") return false;
  try {
    return pathToFileURL(realpathSync(entry)).href === import.meta.url;
  } catch {
    // argv[1] 指向不存在的路径时不要拖垮启动流程，交给 `node <path>` 自己报错。
    return false;
  }
}

if (isEntryPoint()) {
  void main();
}
