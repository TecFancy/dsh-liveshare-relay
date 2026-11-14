/**
 * Relay 主入口：组装配置、存储、认证、隧道，启动 HTTP + WebSocket 服务。
 */

import { createServer, type Server } from 'node:http';
import { WebSocketServer, type WebSocket } from 'ws';
import { loadConfig, ConfigError, type RelayConfig } from './config/index.js';
import { openStores, type Stores } from './store/index.js';
import { loadUsers, UserDirectory, UsersFileError } from './auth/users.js';
import { SessionService } from './auth/session.js';
import { RateLimiter } from './auth/rate-limit.js';
import { sendJson, sendText, requestUrl } from './http/index.js';
import { OwnerAuthService } from './owner/auth-code.js';
import { TunnelManager } from './owner/tunnel.js';
import { parseRegistration, RegistrationRejected } from './owner/registration.js';
import { routeOwnerEndpoint, type OwnerEndpointDeps } from './owner/endpoints.js';
import { currentOwnerId, ensureOwnerRecord, handleLoginPage, handleLoginSubmit, handleLogout, type LoginDeps } from './owner/login.js';

/** 运行中的 Relay 实例。 */
export interface Relay {
  readonly config: RelayConfig;
  readonly stores: Stores;
  readonly users: UserDirectory;
  readonly sessions: SessionService;
  readonly tunnel: TunnelManager;
  readonly server: Server;
  listen(): Promise<{ host: string; port: number }>;
  close(): Promise<void>;
}

/**
 * 创建一个 Relay 实例（不启动监听）。
 * @param config - 已校验的配置。
 * @returns Relay 实例。
 */
export function createRelay(config: RelayConfig): Relay {
  const users = new UserDirectory(loadUsers(config.usersFile));
  const stores = openStores(config.databasePath);
  const sessions = new SessionService(stores.sessions, config.sessionTtlMs);
  const loginLimiter = new RateLimiter(config.loginMaxAttempts, config.loginWindowMs);
  const tunnel = new TunnelManager();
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

  const wss = new WebSocketServer({ noServer: true, maxPayload: config.maxWebSocketPayloadBytes });

  server.on('upgrade', (req, socket, head) => {
    const url = requestUrl(req);
    if (url.pathname !== '/__tunnel_gateway__') {
      // 拒绝必须在 101 之前用 HTTP 状态码给出，否则 owner 会无限重连
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    let registration;
    try {
      registration = parseRegistration(url);
    } catch (error) {
      const status = error instanceof RegistrationRejected ? error.status : 400;
      const message = error instanceof Error ? error.message : 'bad registration';
      socket.write(
        `HTTP/1.1 ${String(status)} ${statusText(status)}\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: ${String(Buffer.byteLength(message))}\r\n\r\n${message}`,
      );
      socket.destroy();
      return;
    }

    // 认证：Bearer gateway token 必须存在
    const authHeader = req.headers['authorization'];
    const authValue = Array.isArray(authHeader) ? authHeader[0] : authHeader;
    const tokenMatch = authValue === undefined ? null : /^Bearer (.+)$/u.exec(authValue.trim());
    const gatewayToken = tokenMatch?.[1] ?? '';
    if (gatewayToken === '') {
      socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws: WebSocket) => {
      tunnel.register(ws, registration, gatewayToken);
      stores.audit.record({
        at: now(),
        event: 'owner.registered',
        shareId: registration.shareId,
        outcome: 'ok',
        detail: `session=${registration.sessionId}`,
      });
    });
  });

  async function handleRequest(
    req: import('node:http').IncomingMessage,
    res: import('node:http').ServerResponse,
  ): Promise<void> {
    const url = requestUrl(req);
    const path = url.pathname;

    // 健康检查：不需要认证
    if (path === '/__liveshare/health' || path === '/health') {
      sendJson(res, 200, { ok: true, version: '0.1.0', protocolVersion: 1 });
      return;
    }

    // owner 登录
    if (path === '/__liveshare/owner-login') {
      if (req.method === 'GET') {
        handleLoginPage(req, res, url, loginDeps);
        return;
      }
      if (req.method === 'POST') {
        await handleLoginSubmit(req, res, loginDeps, config.maxRequestBodyBytes);
        return;
      }
      sendText(res, 405, 'method not allowed');
      return;
    }
    if (path === '/__liveshare/owner-logout' && req.method === 'POST') {
      handleLogout(req, res, loginDeps);
      return;
    }

    // owner 协议端点
    // 先确保 owner 记录存在（授权码和分享的外键目标），再交给端点处理
    const sessionUserId = currentOwnerId(req, loginDeps);
    const sessionOwnerId =
      sessionUserId === undefined ? undefined : ensureOwnerRecord(sessionUserId, { ...loginDeps, owners: stores.owners });
    if (await routeOwnerEndpoint(req, res, url, ownerDeps, sessionOwnerId)) return;

    sendText(res, 404, 'not found');
  }

  return {
    config,
    stores,
    users,
    sessions,
    tunnel,
    server,
    listen() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(config.port, config.host, () => {
          server.removeListener('error', reject);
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
      return 'Bad Request';
    case 401:
      return 'Unauthorized';
    case 403:
      return 'Forbidden';
    case 404:
      return 'Not Found';
    case 426:
      return 'Upgrade Required';
    default:
      return 'Error';
  }
}

/** 进程入口。 */
async function main(): Promise<void> {
  let config: RelayConfig;
  try {
    config = loadConfig();
  } catch (error) {
    if (error instanceof ConfigError) {
      process.stderr.write(`relay: configuration error: ${error.message}\n`);
      process.exit(1);
    }
    throw error;
  }

  let relay: Relay;
  try {
    relay = createRelay(config);
  } catch (error) {
    if (error instanceof UsersFileError) {
      process.stderr.write(`relay: users file error: ${error.message}\n`);
      process.exit(1);
    }
    throw error;
  }

  const { host, port } = await relay.listen();
  process.stdout.write(`relay listening on http://${host}:${String(port)}\n`);

  // 定期清理：过期 session、授权码、限速空桶、审计保留期。
  // 不清理会让内存和数据库无限增长——第三方 relay 的 shares.json 就是这么烂掉的。
  const pruneTimer = setInterval(() => {
    const now = Date.now();
    relay.sessions.prune(now);
    relay.stores.authCodes.prune(now);
    relay.stores.sessions.prune(now);
    relay.stores.audit.prune(now - 90 * 24 * 3600_000);
  }, 60_000);
  pruneTimer.unref();

  const shutdown = (signal: string): void => {
    process.stdout.write(`relay: received ${signal}, shutting down\n`);
    clearInterval(pruneTimer);
    void relay.close().then(() => {
      process.exit(0);
    });
  };
  process.on('SIGTERM', () => {
    shutdown('SIGTERM');
  });
  process.on('SIGINT', () => {
    shutdown('SIGINT');
  });
}

if (process.argv[1] !== undefined && import.meta.url === `file://${process.argv[1]}`) {
  void main();
}
