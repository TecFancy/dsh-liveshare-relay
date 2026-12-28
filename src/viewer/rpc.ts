/**
 * viewer RPC：把访客请求转发给 owner。
 *
 * relay 只读 `op` 和 `id` 做路由，`body`/`payload` 原样转发不解析。
 * 这是协议要求，也是安全边界——relay 不该理解业务内容。
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import { readJson, sendJson, BodyTooLargeError } from "../http/index.js";
import type { TunnelManager } from "../owner/tunnel.js";
import type { AuditStore } from "../store/index.js";
import type { RateLimiter } from "../auth/rate-limit.js";
import { isReadOnlyViewerRequest, callEndpointOf } from "./policy.js";
import type { ShareRpcActor } from "@deepseek-ai/dsh-experimental-liveshare-protocol";
import {
  denyTexts,
  viewerLocaleFromAcceptLanguage,
  WATCH_ONLY_DENIED_CODE,
} from "./messages.js";
import type { SharePolicy } from "./policy.js";

/** Снимок политики доступа для одного запроса. */
export interface ViewerPolicySnapshot {
  /** Политика шара. */
  readonly policy: SharePolicy;
  /**
   * Эффективный режим «только чтение»: шар `watch-only` или пользователь без
   * `canInteract`. Само решение о дропе принимает он; `policy` нужен только для
   * текста отказа (`watch-only` — «действует политика доступа к сеансу»,
   * `interactive` при `watchOnly: true` — «ограничение учётной записи»).
   */
  readonly watchOnly: boolean;
}

/** viewer RPC 的依赖。 */
export interface ViewerRpcDeps {
  readonly tunnel: TunnelManager;
  readonly maxBodyBytes: number;
  readonly streams: import("./streams.js").StreamTracker;
  readonly now: () => number;
  /**
   * Свежий снимок доступа для этого запроса; `undefined` — доступ отозван
   * (шара нет, истёк срок, остановлен, сессия зрителя погашена/истекла или
   * зритель потерял `canView` — забанен, отключён, удалён).
   *
   * Вызывается **после** чтения тела запроса, а не до: `readJson` — это `await`,
   * и за это время политику могли переключить в `interactive` (`share set-policy`
   * из CLI или админ-API, другой процесс). Решение по снимку, снятому до чтения
   * тела, пропустило бы интерактивный кадр в `watch-only`-шаре — то есть ровно
   * то, что политика должна блокировать. По той же причине здесь перепроверяется
   * и сам зритель: `watchOnly` от забаненного лишь дропал бы интерактив, а
   * read-only `call` (`/api/session/state`) дошёл бы до владельца после бана.
   */
  readonly policyNow: () => ViewerPolicySnapshot | undefined;
  /** Аудит: пишем отклонённые кадры (тип, пользователь, шар; без содержимого). */
  readonly audit: AuditStore;
  /** Лимит на флуд отклонёнными кадрами в минуту на зрителя. */
  readonly denyLimiter: RateLimiter;
}

/** 支持的 op。 */
const SUPPORTED_OPS = new Set([
  "call",
  "stream-open",
  "stream-next",
  "stream-cancel",
]);

/**
 * 处理 `POST /__share/rpc`。
 *
 * 请求体形状（由 carrier 脚本生成）：
 * - `{op: 'call', path, body}`
 * - `{op: 'stream-open', id, endpoint, payload}`
 * - `{op: 'stream-next', id}`
 * - `{op: 'stream-cancel', id}`
 * @param req - 请求。
 * @param res - 响应。
 * @param shareId - 分享 id。
 * @param actor - 访客身份（由 relay 构造，不来自请求体）。
 * @param deps - 依赖。
 */
export async function handleViewerRpc(
  req: IncomingMessage,
  res: ServerResponse,
  shareId: string,
  actor: ShareRpcActor,
  deps: ViewerRpcDeps,
): Promise<void> {
  let body: unknown;
  try {
    body = await readJson(req, deps.maxBodyBytes);
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      sendJson(res, 413, { error: "request-too-large" });
      return;
    }
    sendJson(res, 400, { error: "invalid-request" });
    return;
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    sendJson(res, 400, { error: "invalid-request" });
    return;
  }
  const record = body as Record<string, unknown>;
  const op = typeof record["op"] === "string" ? record["op"] : "";
  if (!SUPPORTED_OPS.has(op)) {
    sendJson(res, 400, { error: "invalid-request" });
    return;
  }

  const viewerKey = `${actor.providerId}:${actor.tenantId}:${actor.subjectId}`;

  // watch-only: интерактивные каналы дропаются **до** форварда — хост их вообще не
  // видит. Это не «переслать и пометить», а именно drop. Ответ — явная ошибка.
  // Проверяем до трекинга потоков, чтобы отклонённый call не трогал состояние стримов.
  // `call` — это не только ввод: чтение сессий (`/api/session/list`, `/api/session/state`,
  // …) идёт тем же op, поэтому решение принимает `isReadOnlyViewerRequest` по эндпоинту.
  const path = typeof record["path"] === "string" ? record["path"] : "";
  // Снимок доступа берём после чтения тела: пока шёл `readJson`, политику могли
  // переключить в `interactive` — тогда интерактивный кадр обязан пройти (а при
  // отзыве доступа — не пройти вовсе).
  const snapshot = deps.policyNow();
  if (snapshot === undefined) {
    sendJson(res, 403, { error: "access-revoked" });
    return;
  }
  if (snapshot.watchOnly && !isReadOnlyViewerRequest(op, path)) {
    const now = deps.now();
    // Защита от флуда: серия отказов от одного зрителя блокируется на окно лимита.
    if (deps.denyLimiter.isBlocked(viewerKey, now)) {
      sendJson(res, 429, { error: "too-many-denied" });
      return;
    }
    deps.denyLimiter.recordFailure(viewerKey, now);
    deps.audit.record({
      at: now,
      event: "viewer.frame.denied",
      shareId,
      actorKey: viewerKey,
      outcome: "denied",
      // Только метаданные: имя op и нормализованный эндпоинт вызова (без тела,
      // query и fragment) — `path` приходит из JSON-тела, а не из строки запроса,
      // поэтому его длину ничто, кроме нормализации, не ограничивает.
      detail: op === "call" ? `op=call path=${auditCallPath(path)}` : `op=${op}`,
    });
    // Форма ошибки — `{ error: { code, message } }`: именно её читает carrier
    // (`viewer-carrier.ts`), и только такой `code` проходит его `codeShaped`.
    // Прежний `watch_only_denied` (подчёркивания) деградировал до `liveshare/relay-error`,
    // и зритель видел «Relay answered HTTP 403» без объяснения.
    const locale = viewerLocaleFromAcceptLanguage(req.headers["accept-language"]);
    const texts = denyTexts(locale);
    sendJson(res, 403, {
      error: {
        code: WATCH_ONLY_DENIED_CODE,
        message: snapshot.policy === "watch-only" ? texts.policy : texts.account,
      },
    });
    return;
  }

  // 构造转发帧：只保留协议字段，丢弃任何夹带的身份字段
  const forwarded = buildForwardedBody(op, record);

  // 流跟踪：强制空闲 TTL、并发上限和 viewer 归属
  const streamId = typeof record["id"] === "number" ? record["id"] : 0;
  if (op === "stream-open") {
    // 整个 open 只取一次时间：先按空闲 TTL 清过期流（并通知 owner），再判断 id 冲突和配额。
    // 分开取时间的话，两次 Date.now() 之间跨过 TTL 的记录会被 open() 内部的兜底 prune
    // 悄悄删掉、发出不出去取消；也避免过期记录把「可复用的 id」误判成 409。
    const now = deps.now();
    for (const expired of deps.streams.prune(now)) {
      // owner 的 stream-cancel 校验 sameActor：必须用开这条流的原 actor 发。
      void deps.tunnel
        .forward(
          expired.shareId,
          { op: "stream-cancel", id: expired.id },
          expired.actor ?? actor,
        )
        .catch(() => undefined);
    }
    // 别的访客占着同一个流 id：答 409，而不是 429（不是配额问题），也不改归属
    if (deps.streams.conflict(shareId, viewerKey, streamId)) {
      sendJson(res, 409, { error: "stream-conflict" });
      return;
    }
    const opened = deps.streams.open(shareId, viewerKey, streamId, now, {
      actor,
      onEvict: (evictedId) => {
        // 淘汰只删 relay 的本地记录；owner 那边还挂着这条流，要等它自己的 120s 空闲 TTL。
        // 顺手发一帧 stream-cancel 让 owner 立刻回收——best-effort，失败也不影响新流。
        // 被淘汰的流一定属于同一访客（见 StreamTracker.open），所以用当前 actor 即可。
        void deps.tunnel
          .forward(shareId, { op: "stream-cancel", id: evictedId }, actor)
          .catch(() => undefined);
      },
    });
    if (!opened) {
      sendJson(res, 429, { error: "too-many-streams" });
      return;
    }
  } else if (op === "stream-next") {
    // 必须校验归属：否则一个访客能刷新别人的流
    if (!deps.streams.touch(shareId, viewerKey, streamId, deps.now())) {
      sendJson(res, 404, { error: "stream-not-found" });
      return;
    }
  } else if (op === "stream-cancel") {
    // 必须校验归属：否则一个访客能取消别人的流
    if (!deps.streams.close(shareId, viewerKey, streamId)) {
      sendJson(res, 404, { error: "stream-not-found" });
      return;
    }
  }

  try {
    const answer = await deps.tunnel.forward(shareId, forwarded, actor);
    if (answer.body === undefined) {
      res.writeHead(answer.status, { "cache-control": "no-store" });
      res.end();
      return;
    }
    sendJson(res, answer.status, answer.body);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message === "owner-offline") {
      sendJson(res, 503, { error: "owner-offline" });
      return;
    }
    if (message === "request-timeout") {
      sendJson(res, 504, { error: "gateway-timeout" });
      return;
    }
    if (message === "cancelled") {
      sendJson(res, 499, { error: "gateway/cancelled" });
      return;
    }
    sendJson(res, 502, { error: "relay-unreachable" });
  }
}

/**
 * `path` для записи в аудит отказа: только нормализованный эндпоинт `/api/<endpoint>`.
 *
 * Классификация отказа (`isInteractiveViewerCall`) и так смотрит только на
 * эндпоинт, поэтому query, fragment, дубли слэшей и прочий клиентский текст в
 * аудите не нужны: строка живёт 90 дней, а `path` из тела кадра может быть
 * размером с весь лимит тела запроса.
 * @param path - `path` из тела `call`.
 * @returns Нормализованный путь либо `"?"`, если `/api/` в пути нет.
 */
function auditCallPath(path: string): string {
  const endpoint = callEndpointOf(path);
  return endpoint === undefined ? "?" : `/api/${endpoint}`;
}

/**
 * 构造转发给 owner 的请求体。
 *
 * **只保留协议定义的字段**，丢弃任何其他内容——特别是防止访客在请求体里
 * 夹带 `actor`、`credential` 等身份字段试图冒充。
 * @param op - 操作名。
 * @param record - 原始请求体。
 * @returns 转发体。
 */
function buildForwardedBody(
  op: string,
  record: Record<string, unknown>,
): unknown {
  switch (op) {
    case "call":
      return {
        op: "call",
        path: typeof record["path"] === "string" ? record["path"] : "",
        body: record["body"],
      };
    case "stream-open":
      return {
        op: "stream-open",
        id: typeof record["id"] === "number" ? record["id"] : 0,
        endpoint:
          typeof record["endpoint"] === "string" ? record["endpoint"] : "",
        payload: record["payload"],
      };
    case "stream-next":
      return {
        op: "stream-next",
        id: typeof record["id"] === "number" ? record["id"] : 0,
      };
    case "stream-cancel":
      return {
        op: "stream-cancel",
        id: typeof record["id"] === "number" ? record["id"] : 0,
      };
    default:
      return { op };
  }
}
