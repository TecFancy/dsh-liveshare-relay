/**
 * owner 注册握手：解析 WebSocket 注册 URL 的查询参数。
 *
 * 这是 relay 与 owner 的第一个接触点。所有校验必须在 WebSocket 101 之前完成——
 * 协议明确要求：拒绝必须用 HTTP 状态码给出，否则 owner worker 会无限重连。
 */

import { LIVESHARE_PROTOCOL_VERSION } from "@deepseek-ai/dsh-experimental-liveshare-protocol";
import type { SharePolicy } from "../store/index.js";
import { parseSharePolicy } from "../viewer/policy.js";

/** 一次注册请求解析后的结果。 */
export interface RegistrationRequest {
  readonly shareId: string;
  readonly sessionId: string;
  readonly sessionTitle: string;
  readonly accessMode: "open" | "selected";
  readonly sessionMode: "view" | "write";
  /**
   * Политика релея. `undefined` — «хост политику не заявляет»: релей сохраняет
   * уже записанную политику шара, а для нового шара берёт `interactive`.
   * DSH-хост этот параметр не передаёт вовсе (`registration-url.ts`), поэтому
   * отсутствие нельзя читать как `interactive`: иначе перезапуск DSH или
   * реконнект туннеля сбрасывал бы `watch-only` (см. план 12).
   */
  readonly policy: SharePolicy | undefined;
  readonly allowsFork: boolean;
  readonly allowedSubjectIds: readonly string[];
  readonly expiresAt: string | undefined;
  readonly ownerDisplayName: string;
  readonly ownerProviderId: string | undefined;
  readonly ownerTenantId: string | undefined;
  readonly ownerInstanceId: string | undefined;
  readonly dshVersion: string | undefined;
  readonly capabilities: readonly string[];
}

/** 注册被拒绝，携带应返回的 HTTP 状态码。 */
export class RegistrationRejected extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "RegistrationRejected";
  }
}

/**
 * 把 `approval` 归一化成 `selected`。
 *
 * `approval` 是 owner 侧已退役的旧拼写（`owner-persistence.ts:254-255`），
 * 读回来映射成 `selected`。relay 保持同样行为，不引入第三种运行时状态。
 * @param raw - 原始值。
 * @returns 归一化后的模式，或 undefined 表示未知值。
 */
function normalizeAccessMode(raw: string): "open" | "selected" | undefined {
  if (raw === "open") return "open";
  if (raw === "selected" || raw === "approval") return "selected";
  return undefined;
}

/**
 * 解析注册 URL。
 * @param url - 注册请求的 URL。
 * @returns 解析后的注册请求。
 * @throws {RegistrationRejected} 任何字段非法时，携带应返回的状态码。
 */
export function parseRegistration(url: URL): RegistrationRequest {
  const params = url.searchParams;

  // 协议版本必须精确匹配。不匹配返回 426，owner 会据此提示升级。
  const protocolVersion =
    params.get("protocolVersion") ?? String(LIVESHARE_PROTOCOL_VERSION);
  if (protocolVersion !== String(LIVESHARE_PROTOCOL_VERSION)) {
    throw new RegistrationRejected(
      426,
      `relay speaks protocol ${String(LIVESHARE_PROTOCOL_VERSION)}, owner sent ${protocolVersion}`,
    );
  }

  const shareId = params.get("shareId") ?? "";
  if (shareId === "")
    throw new RegistrationRejected(400, "shareId is required");

  const sessionId = params.get("sessionId") ?? "";
  if (sessionId === "")
    throw new RegistrationRejected(400, "sessionId is required");

  const rawAccessMode = params.get("accessMode") ?? "open";
  const accessMode = normalizeAccessMode(rawAccessMode);
  if (accessMode === undefined) {
    throw new RegistrationRejected(
      403,
      `unsupported access mode ${JSON.stringify(rawAccessMode)}`,
    );
  }

  // 缺 sessionMode 读作 view（协议规定的默认值，更严格的那一档）
  const rawSessionMode = params.get("sessionMode") ?? "view";
  if (rawSessionMode !== "view" && rawSessionMode !== "write") {
    throw new RegistrationRejected(
      403,
      `unsupported session mode ${JSON.stringify(rawSessionMode)}`,
    );
  }

  // Политика релея: отдельна от sessionMode. Отсутствие — «не менять»
  // (не `interactive`): DSH-хост параметр не шлёт, и каждый его реконнект
  // сбрасывал бы watch-only в interactive.
  const rawPolicy = params.get("policy");
  let policy: SharePolicy | undefined;
  if (rawPolicy !== null) {
    policy = parseSharePolicy(rawPolicy);
    if (policy === undefined) {
      throw new RegistrationRejected(
        403,
        `unsupported share policy ${JSON.stringify(rawPolicy)}`,
      );
    }
  }

  // 缺 allowsFork 读作不允许
  const allowsFork = params.get("allowsFork") === "1";

  const allowedSubjectIds = params
    .getAll("allowedSubjectId")
    .filter((id) => id !== "");
  // selected 模式必须有白名单，否则等于 open——这是失败关闭的关键
  if (accessMode === "selected" && allowedSubjectIds.length === 0) {
    throw new RegistrationRejected(
      403,
      "selected access mode requires at least one allowedSubjectId",
    );
  }

  const expiresAt = params.get("expiresAt") ?? undefined;
  if (expiresAt !== undefined) {
    const parsed = Date.parse(expiresAt);
    if (!Number.isFinite(parsed)) {
      throw new RegistrationRejected(
        400,
        `expiresAt is not a valid date: ${JSON.stringify(expiresAt)}`,
      );
    }
  }

  const capabilities = (params.get("capabilities") ?? "")
    .split(",")
    .map((value) => value.trim())
    .filter((value) => value !== "");

  return {
    shareId,
    sessionId,
    sessionTitle: params.get("sessionTitle") ?? "",
    accessMode,
    sessionMode: rawSessionMode,
    policy,
    allowsFork,
    allowedSubjectIds,
    expiresAt,
    ownerDisplayName: params.get("ownerDisplayName") ?? "",
    ownerProviderId: params.get("ownerProviderId") ?? undefined,
    ownerTenantId: params.get("ownerTenantId") ?? undefined,
    ownerInstanceId: params.get("ownerInstanceId") ?? undefined,
    dshVersion: params.get("dshVersion") ?? undefined,
    capabilities,
  };
}

/**
 * 构造注册 URL（测试和客户端用）。
 * @param base - relay 的 base URL。
 * @param request - 注册参数。
 * @returns 完整的 WebSocket URL。
 */
export function buildRegistrationUrl(
  base: string,
  request: RegistrationRequest,
): URL {
  const url = new URL(`${base.replace(/\/+$/u, "")}/__tunnel_gateway__`);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  const params = url.searchParams;
  params.set("shareId", request.shareId);
  params.set("sessionId", request.sessionId);
  params.set("sessionTitle", request.sessionTitle);
  params.set("accessMode", request.accessMode);
  params.set("sessionMode", request.sessionMode);
  if (request.policy !== undefined) params.set("policy", request.policy);
  params.set("protocolVersion", String(LIVESHARE_PROTOCOL_VERSION));
  params.set("capabilities", request.capabilities.join(","));
  if (request.allowsFork) params.set("allowsFork", "1");
  if (request.ownerDisplayName !== "")
    params.set("ownerDisplayName", request.ownerDisplayName);
  if (request.ownerProviderId !== undefined)
    params.set("ownerProviderId", request.ownerProviderId);
  if (request.ownerTenantId !== undefined)
    params.set("ownerTenantId", request.ownerTenantId);
  if (request.ownerInstanceId !== undefined)
    params.set("ownerInstanceId", request.ownerInstanceId);
  if (request.dshVersion !== undefined)
    params.set("dshVersion", request.dshVersion);
  if (request.expiresAt !== undefined)
    params.set("expiresAt", request.expiresAt);
  for (const subject of request.allowedSubjectIds)
    params.append("allowedSubjectId", subject);
  return url;
}
