/**
 * Relay 主入口：组装配置、存储、认证，启动 HTTP 服务。
 *
 * P1 阶段只提供健康检查和登录页骨架，协议端点留给 P2/P3。
 * 但服务必须能独立启动、重启、优雅关闭——这是 P1 的验收标准。
 */

import { createServer, type Server } from 'node:http';
import { loadConfig, ConfigError, type RelayConfig } from './config/index.js';
import { openStores, type Stores } from './store/index.js';
import { loadUsers, UserDirectory, UsersFileError } from './auth/users.js';
import { SessionService } from './auth/session.js';
import { RateLimiter } from './auth/rate-limit.js';
import { sendJson, sendText, requestUrl } from './http/index.js';

/** 运行中的 Relay 实例。 */
export interface Relay {
  readonly config: RelayConfig;
  readonly stores: Stores;
  readonly users: UserDirectory;
  readonly sessions: SessionService;
  readonly loginLimiter: RateLimiter;
  readonly server: Server;
  /** 启动监听。 */
  listen(): Promise<{ host: string; port: number }>;
  /** 优雅关闭：停止接受新连接，关闭数据库。 */
  close(): Promise<void>;
}

/**
 * 创建一个 Relay 实例（不启动监听）。
 * @param config - 已校验的配置。
 * @returns Relay 实例。
 * @throws {UsersFileError} 用户目录不可读或格式非法时。
 */
export function createRelay(config: RelayConfig): Relay {
  const users = new UserDirectory(loadUsers(config.usersFile));
  const stores = openStores(config.databasePath);
  const sessions = new SessionService(stores.sessions, config.sessionTtlMs);
  const loginLimiter = new RateLimiter(config.loginMaxAttempts, config.loginWindowMs);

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

  async function handleRequest(
    req: import('node:http').IncomingMessage,
    res: import('node:http').ServerResponse,
  ): Promise<void> {
    const url = requestUrl(req);
    const path = url.pathname;

    // 健康检查：不需要认证，供 systemd / 监控探活
    if (path === '/__liveshare/health' || path === '/health') {
      sendJson(res, 200, {
        ok: true,
        version: '0.1.0',
        protocolVersion: 1,
      });
      return;
    }

    // P1 阶段：其余路径返回 404，协议端点在 P2/P3 实现
    sendText(res, 404, 'not found');
  }

  return {
    config,
    stores,
    users,
    sessions,
    loginLimiter,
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
        server.close((error) => {
          stores.db.close();
          if (error !== undefined) reject(error);
          else resolve();
        });
      });
    },
  };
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

  const shutdown = (signal: string): void => {
    process.stdout.write(`relay: received ${signal}, shutting down\n`);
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

// 只有直接运行时才启动，被 import 时不启动（测试需要）
if (process.argv[1] !== undefined && import.meta.url === `file://${process.argv[1]}`) {
  void main();
}
