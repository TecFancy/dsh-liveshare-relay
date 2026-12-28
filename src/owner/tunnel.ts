/**
 * 隧道管理：owner 的 WebSocket 连接、分享注册、请求路由。
 *
 * 关键设计：
 * - 每个 shareId 最多一个活跃连接（owner 重连时旧连接被替换）
 * - 用「连接代次」区分新旧连接，防止旧连接的迟到帧被误处理
 * - 断线时所有在途请求立即失败，不自动重放（非幂等操作不能重放）
 */

import type { WebSocket } from "ws";
import {
  parseGatewayFrame,
  sendFrame,
  rawText,
  type Frame,
  type ShareRpcFrame,
  type ShareRpcActor,
} from "@deepseek-ai/dsh-experimental-liveshare-protocol";
import type { RegistrationRequest } from "./registration.js";
import { safeEqual } from "../shared/crypto.js";
import { noopLogger, type Logger } from "../log/index.js";

/** 一个在途请求。 */
interface PendingRequest {
  readonly id: number;
  readonly resolve: (value: { status: number; body?: unknown }) => void;
  readonly reject: (error: Error) => void;
  readonly timer: NodeJS.Timeout;
}

/** 一个 owner 连接。 */
interface OwnerConnection {
  readonly socket: WebSocket;
  readonly registration: RegistrationRequest;
  readonly gatewayToken: string;
  /** 连接代次，每次重连 +1。 */
  readonly epoch: number;
  readonly pending: Map<number, PendingRequest>;
  nextRequestId: number;
}

/** 请求超时。 */
const REQUEST_TIMEOUT_MS = 30_000;

/** 每个分享最多同时有多少个在途请求。 */
const MAX_PENDING_PER_SHARE = 64;

/** 隧道管理器。 */
export class TunnelManager {
  /** shareId → 当前活跃连接。 */
  private readonly connections = new Map<string, OwnerConnection>();
  /** shareId → 当前代次。 */
  private readonly epochs = new Map<string, number>();

  /**
   * @param logger - логгер релея; по умолчанию no-op (тесты и встраивание).
   */
  constructor(private readonly logger: Logger = noopLogger) {}

  /**
   * 注册一个 owner 连接。
   *
   * 如果该 shareId 已有连接，旧连接会被关闭——owner 重连场景。
   * @param socket - WebSocket 连接。
   * @param registration - 解析后的注册参数。
   * @param gatewayToken - 该连接的 gateway token。
   * @returns 连接代次。
   */
  register(
    socket: WebSocket,
    registration: RegistrationRequest,
    gatewayToken: string,
  ): number {
    const previous = this.connections.get(registration.shareId);
    if (previous !== undefined) {
      // 旧连接的所有在途请求立即失败，不重放
      this.failPending(
        previous,
        new Error("owner reconnected, request abandoned"),
      );
      try {
        previous.socket.close(4000, "replaced by a newer registration");
      } catch {
        // 关闭失败不影响新连接
      }
    }

    const epoch = (this.epochs.get(registration.shareId) ?? 0) + 1;
    this.epochs.set(registration.shareId, epoch);

    const connection: OwnerConnection = {
      socket,
      registration,
      gatewayToken,
      epoch,
      pending: new Map(),
      nextRequestId: 1,
    };
    this.connections.set(registration.shareId, connection);

    socket.on("message", (data: unknown) => {
      this.handleMessage(connection, data);
    });
    socket.on("close", () => {
      this.handleClose(connection);
    });
    socket.on("error", (error: Error) => {
      this.logger.warn("owner.socket.error", error.message, {
        shareId: connection.registration.shareId,
      });
      this.handleClose(connection);
    });

    return epoch;
  }

  /**
   * 判断一个 shareId 是否有活跃连接。
   * @param shareId - 分享 id。
   * @returns 是否在线。
   */
  isOnline(shareId: string): boolean {
    return this.connections.has(shareId);
  }

  /**
   * 取一个分享的注册信息。
   * @param shareId - 分享 id。
   * @returns 注册信息，或 undefined。
   */
  registrationOf(shareId: string): RegistrationRequest | undefined {
    return this.connections.get(shareId)?.registration;
  }

  /**
   * 校验一个 gateway token 是否属于某个分享的当前连接。
   *
   * owner 的 `GET /__liveshare/requests` 只带 `Authorization: Bearer <gatewayToken>`，
   * 不带 owner credential。所以 relay 必须用这个 token 本身做认证：
   * 它必须等于该 share 当前连接的 token，否则就是伪造或过期。
   * @param shareId - 分享 id。
   * @param token - 请求带来的 Bearer token。
   * @returns 是否匹配当前连接。
   */
  verifyGatewayToken(shareId: string, token: string): boolean {
    if (token === "") return false;
    const connection = this.connections.get(shareId);
    if (connection === undefined) return false;
    return safeEqual(connection.gatewayToken, token);
  }

  /**
   * 向 owner 转发一个访客请求。
   *
   * 请求体原样转发，relay 不解析内容——这是协议要求，也是安全边界。
   * @param shareId - 分享 id。
   * @param body - 访客请求体（不透明）。
   * @param actor - relay 认证的访客身份。
   * @returns owner 的应答。
   * @throws {Error} 分享不在线、pending 已满或请求超时时。
   */
  async forward(
    shareId: string,
    body: unknown,
    actor: ShareRpcActor,
  ): Promise<{ status: number; body?: unknown }> {
    const connection = this.connections.get(shareId);
    if (connection === undefined) {
      throw new Error("owner-offline");
    }
    // pending 上限：防止一个访客用大量并发请求撑爆内存
    if (connection.pending.size >= MAX_PENDING_PER_SHARE) {
      throw new Error("too-many-pending");
    }

    const id = connection.nextRequestId;
    connection.nextRequestId += 1;

    const frame: ShareRpcFrame = { type: "share-rpc", id, body, actor };

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        connection.pending.delete(id);
        reject(new Error("request-timeout"));
      }, REQUEST_TIMEOUT_MS);

      connection.pending.set(id, { id, resolve, reject, timer });
      sendFrame(connection.socket, frame as Frame);
    });
  }

  /**
   * 取消一个在途请求。
   * @param shareId - 分享 id。
   * @param id - 请求 id。
   */
  cancel(shareId: string, id: number): void {
    const connection = this.connections.get(shareId);
    if (connection === undefined) return;
    const pending = connection.pending.get(id);
    if (pending === undefined) return;
    clearTimeout(pending.timer);
    connection.pending.delete(id);
    pending.reject(new Error("cancelled"));
    sendFrame(connection.socket, { type: "share-rpc-cancel", id });
  }

  /**
   * 主动断开一个分享的连接（停止分享时）。
   * @param shareId - 分享 id。
   */
  disconnect(shareId: string): void {
    const connection = this.connections.get(shareId);
    if (connection === undefined) return;
    this.failPending(connection, new Error("share stopped"));
    this.connections.delete(shareId);
    try {
      connection.socket.close(4001, "share stopped");
    } catch {
      // 忽略
    }
  }

  /** 关闭全部连接（进程退出时）。 */
  closeAll(): void {
    for (const shareId of [...this.connections.keys()]) {
      this.disconnect(shareId);
    }
  }

  private handleMessage(connection: OwnerConnection, data: unknown): void {
    // 只处理当前代次的消息，旧连接的迟到帧直接丢弃
    const current = this.connections.get(connection.registration.shareId);
    if (current !== connection) return;

    const text = rawText(data as Buffer | ArrayBuffer | Buffer[]);
    const frame = parseGatewayFrame(text);
    if (frame === undefined) return;

    if (frame.type === "share-rpc-res") {
      const pending = connection.pending.get(frame.id);
      if (pending === undefined) return;
      clearTimeout(pending.timer);
      connection.pending.delete(frame.id);
      pending.resolve({
        status: frame.status,
        ...(frame.body === undefined ? {} : { body: frame.body }),
      });
    }
  }

  private handleClose(connection: OwnerConnection): void {
    const current = this.connections.get(connection.registration.shareId);
    // 只有当前连接关闭才清理；被替换的旧连接关闭不影响新连接
    if (current !== connection) return;
    this.connections.delete(connection.registration.shareId);
    this.failPending(connection, new Error("owner-disconnected"));
  }

  private failPending(connection: OwnerConnection, error: Error): void {
    for (const pending of connection.pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(error);
    }
    connection.pending.clear();
  }
}
