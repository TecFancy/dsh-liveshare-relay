/**
 * Relay 配置：从环境变量和命令行参数读取，带安全默认值。
 *
 * 设计原则：所有安全相关的默认值都取「最严格」而不是「最方便」。
 * 第三方 relay 的教训是默认 `accessMode: 'open'` 且无认证，这里不允许重蹈。
 */

import type { LogConfig, LogFormat, LogLevel } from "../log/index.js";
import {
  DEFAULT_INVITE_TTL_MS,
  MAX_INVITE_TTL_MS,
  MIN_INVITE_TTL_MS,
} from "../admin/invites.js";

/** 一个 Relay 实例的完整配置。 */
export interface RelayConfig {
  /** 监听地址，默认只绑回环。 */
  readonly host: string;
  /** 监听端口。 */
  readonly port: number;
  /** 对外公开的 base URL，用于生成分享链接和 cookie 的 Secure 判断。 */
  readonly publicUrl: string;
  /** SQLite 数据库文件路径。 */
  readonly databasePath: string;
  /** users.yaml 路径。 */
  readonly usersFile: string;
  /** HMAC 签名密钥（owner credential 用）。 */
  readonly signingSecret: Buffer;
  /** owner credential 有效期（毫秒）。 */
  readonly ownerCredentialTtlMs: number;
  /** owner 授权码有效期（毫秒）。 */
  readonly ownerAuthCodeTtlMs: number;
  /** Web session 有效期（毫秒）。 */
  readonly sessionTtlMs: number;
  /** 单个请求体上限（字节）。 */
  readonly maxRequestBodyBytes: number;
  /** WebSocket 单帧上限（字节）。 */
  readonly maxWebSocketPayloadBytes: number;
  /** asset 缓存总字节上限。 */
  readonly assetCacheMaxBytes: number;
  /** 单个 asset 缓存条目上限（字节）。 */
  readonly assetCacheEntryMaxBytes: number;
  /** 流空闲 TTL（毫秒），必须小于 owner 侧的 120 秒。 */
  readonly streamIdleTtlMs: number;
  /** 每个 viewer 最多同时持有的 stream 数。 */
  readonly maxStreamsPerViewer: number;
  /** 每个 share 最多同时持有的 stream 数。 */
  readonly maxStreamsPerShare: number;
  /** Лимит отклонённых watch-only кадров: сколько отказов допускается в окне на зрителя. */
  readonly deniedFrameMaxAttempts: number;
  /** Лимит отклонённых watch-only кадров: длина окна (мс). */
  readonly deniedFrameWindowMs: number;
  /** 登录失败限速：窗口内最大尝试次数。 */
  readonly loginMaxAttempts: number;
  /** 登录失败限速：窗口长度（毫秒）。 */
  readonly loginWindowMs: number;
  /** 是否信任反向代理的 X-Forwarded-For。 */
  readonly trustProxy: boolean;
  /** Логирование (по умолчанию выключено). */
  readonly log: LogConfig;
  /** Специальный admin-токен; пустая строка — админ-API выключен. */
  readonly adminToken: string;
  /** Ограничить админ-API loopback-адресами. */
  readonly adminLocalhostOnly: boolean;
  /** Включает веб-панель `/__liveshare/admin-ui/*`; `false` → 404 для всех. */
  readonly adminUiEnabled: boolean;
  /** TTL приглашения по умолчанию (миллисекунды, 1 ч…365 сут). */
  readonly inviteTtlMs: number;
  /** Включённые провайдеры аутентификации (порядок = приоритет). */
  readonly authProviders: readonly string[];
}

/** owner 侧流空闲 TTL 的硬上限：超过它 owner 会先回收流。 */
export const OWNER_STREAM_IDLE_TTL_MS = 120_000;

const DEFAULTS = {
  host: "127.0.0.1",
  port: 8787,
  publicUrl: "",
  databasePath: "./data/relay.db",
  usersFile: "./data/users.yaml",
  ownerCredentialTtlMs: 7 * 24 * 3600_000,
  ownerAuthCodeTtlMs: 60_000,
  sessionTtlMs: 12 * 3600_000,
  maxRequestBodyBytes: 4 * 1024 * 1024,
  maxWebSocketPayloadBytes: 32 * 1024 * 1024,
  assetCacheMaxBytes: 64 * 1024 * 1024,
  assetCacheEntryMaxBytes: 2 * 1024 * 1024,
  streamIdleTtlMs: 90_000,
  maxStreamsPerViewer: 64,
  maxStreamsPerShare: 256,
  deniedFrameMaxAttempts: 60,
  deniedFrameWindowMs: 60_000,
  loginMaxAttempts: 10,
  loginWindowMs: 15 * 60_000,
  trustProxy: false,
  logEnabled: false,
  logLevel: "info" as LogLevel,
  logFormat: "json" as LogFormat,
  logDestination: "stderr",
  logIncludeMeta: true,
  adminToken: "",
  adminLocalhostOnly: true,
  adminUiEnabled: false,
  inviteTtlMs: DEFAULT_INVITE_TTL_MS,
  authProviders: "local-password",
} as const;

/** 配置错误：启动时立即失败，不带病运行。 */
export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

function readString(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: string,
): string {
  const raw = env[name];
  return raw === undefined || raw === "" ? fallback : raw;
}

function readInt(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: number,
  min: number,
  max: number,
): number {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value)) {
    throw new ConfigError(
      `${name} must be an integer, received ${JSON.stringify(raw)}`,
    );
  }
  if (value < min || value > max) {
    throw new ConfigError(
      `${name} must be between ${String(min)} and ${String(max)}, received ${String(value)}`,
    );
  }
  return value;
}

function readBool(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: boolean,
): boolean {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  if (raw === "true" || raw === "1") return true;
  if (raw === "false" || raw === "0") return false;
  throw new ConfigError(
    `${name} must be true/false/1/0, received ${JSON.stringify(raw)}`,
  );
}

/**
 * Прочитать enum-значение из окружения.
 * @param env - процессное окружение.
 * @param name - имя переменной.
 * @param fallback - значение по умолчанию.
 * @param allowed - допустимые значения.
 * @returns проверенное значение.
 * @throws {ConfigError} значение вне допустимого набора.
 */
function readEnum<T extends string>(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: T,
  allowed: readonly T[],
): T {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  if ((allowed as readonly string[]).includes(raw)) return raw as T;
  throw new ConfigError(
    `${name} must be one of ${allowed.join(", ")}, received ${JSON.stringify(raw)}`,
  );
}

/**
 * 读取签名密钥。没有配置时拒绝启动，不生成临时密钥。
 *
 * 理由：临时密钥会让重启后所有 owner credential 失效，用户看到的是「莫名其妙掉登录」，
 * 比启动失败更难排查。宁可启动时明确报错。
 */
function readSigningSecret(env: NodeJS.ProcessEnv): Buffer {
  const raw = env["RELAY_SIGNING_SECRET"];
  if (raw === undefined || raw === "") {
    throw new ConfigError(
      "RELAY_SIGNING_SECRET is required. Generate one with: node -e \"console.log(require('node:crypto').randomBytes(32).toString('base64url'))\"",
    );
  }
  const secret = Buffer.from(raw, "base64url");
  if (secret.length < 32) {
    throw new ConfigError(
      `RELAY_SIGNING_SECRET must decode to at least 32 bytes, received ${String(secret.length)}`,
    );
  }
  return secret;
}

/**
 * 校验并归一化 publicUrl。
 *
 * 只接受 http/https，不允许凭据、查询串和片段——这些都会让 cookie 的 Secure 判断和
 * 分享链接生成出错。
 */
function readPublicUrl(env: NodeJS.ProcessEnv): string {
  const raw = readString(env, "RELAY_PUBLIC_URL", DEFAULTS.publicUrl);
  if (raw === "") return "";
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ConfigError(
      `RELAY_PUBLIC_URL must be an absolute URL, received ${JSON.stringify(raw)}`,
    );
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ConfigError(
      `RELAY_PUBLIC_URL must use http or https, received ${JSON.stringify(url.protocol)}`,
    );
  }
  if (url.username !== "" || url.password !== "") {
    throw new ConfigError("RELAY_PUBLIC_URL must not include credentials");
  }
  if (url.search !== "" || url.hash !== "") {
    throw new ConfigError(
      "RELAY_PUBLIC_URL must not include a query or fragment",
    );
  }
  return url.href.replace(/\/+$/u, "");
}

/**
 * 从环境变量构造配置。
 * @param env - 进程环境，测试时可注入。
 * @returns 校验后的配置。
 * @throws {ConfigError} 任何字段非法时。
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): RelayConfig {
  const streamIdleTtlMs = readInt(
    env,
    "RELAY_STREAM_IDLE_TTL_MS",
    DEFAULTS.streamIdleTtlMs,
    1_000,
    OWNER_STREAM_IDLE_TTL_MS - 1,
  );
  // owner 侧 120 秒没被轮询就回收流；relay 的 TTL 必须严格小于它，否则会出现
  // 「relay 以为流还在、owner 已经回收」的窗口。
  if (streamIdleTtlMs >= OWNER_STREAM_IDLE_TTL_MS) {
    throw new ConfigError(
      `RELAY_STREAM_IDLE_TTL_MS must be less than the owner's ${String(OWNER_STREAM_IDLE_TTL_MS)}ms, received ${String(streamIdleTtlMs)}`,
    );
  }

  return {
    host: readString(env, "RELAY_HOST", DEFAULTS.host),
    port: readInt(env, "RELAY_PORT", DEFAULTS.port, 1, 65_535),
    publicUrl: readPublicUrl(env),
    databasePath: readString(env, "RELAY_DATABASE_PATH", DEFAULTS.databasePath),
    usersFile: readString(env, "RELAY_USERS_FILE", DEFAULTS.usersFile),
    signingSecret: readSigningSecret(env),
    ownerCredentialTtlMs: readInt(
      env,
      "RELAY_OWNER_CREDENTIAL_TTL_MS",
      DEFAULTS.ownerCredentialTtlMs,
      60_000,
      365 * 24 * 3600_000,
    ),
    ownerAuthCodeTtlMs: readInt(
      env,
      "RELAY_OWNER_AUTH_CODE_TTL_MS",
      DEFAULTS.ownerAuthCodeTtlMs,
      10_000,
      600_000,
    ),
    sessionTtlMs: readInt(
      env,
      "RELAY_SESSION_TTL_MS",
      DEFAULTS.sessionTtlMs,
      60_000,
      30 * 24 * 3600_000,
    ),
    maxRequestBodyBytes: readInt(
      env,
      "RELAY_MAX_REQUEST_BODY_BYTES",
      DEFAULTS.maxRequestBodyBytes,
      1_024,
      64 * 1024 * 1024,
    ),
    maxWebSocketPayloadBytes: readInt(
      env,
      "RELAY_MAX_WS_PAYLOAD_BYTES",
      DEFAULTS.maxWebSocketPayloadBytes,
      1_024,
      64 * 1024 * 1024,
    ),
    assetCacheMaxBytes: readInt(
      env,
      "RELAY_ASSET_CACHE_MAX_BYTES",
      DEFAULTS.assetCacheMaxBytes,
      0,
      1024 * 1024 * 1024,
    ),
    assetCacheEntryMaxBytes: readInt(
      env,
      "RELAY_ASSET_CACHE_ENTRY_MAX_BYTES",
      DEFAULTS.assetCacheEntryMaxBytes,
      0,
      64 * 1024 * 1024,
    ),
    streamIdleTtlMs,
    maxStreamsPerViewer: readInt(
      env,
      "RELAY_MAX_STREAMS_PER_VIEWER",
      DEFAULTS.maxStreamsPerViewer,
      1,
      1_000,
    ),
    maxStreamsPerShare: readInt(
      env,
      "RELAY_MAX_STREAMS_PER_SHARE",
      DEFAULTS.maxStreamsPerShare,
      1,
      10_000,
    ),
    deniedFrameMaxAttempts: readInt(
      env,
      "RELAY_DENIED_FRAME_MAX_ATTEMPTS",
      DEFAULTS.deniedFrameMaxAttempts,
      1,
      10_000,
    ),
    deniedFrameWindowMs: readInt(
      env,
      "RELAY_DENIED_FRAME_WINDOW_MS",
      DEFAULTS.deniedFrameWindowMs,
      1_000,
      24 * 3600_000,
    ),
    loginMaxAttempts: readInt(
      env,
      "RELAY_LOGIN_MAX_ATTEMPTS",
      DEFAULTS.loginMaxAttempts,
      1,
      1_000,
    ),
    loginWindowMs: readInt(
      env,
      "RELAY_LOGIN_WINDOW_MS",
      DEFAULTS.loginWindowMs,
      1_000,
      24 * 3600_000,
    ),
    trustProxy: readBool(env, "RELAY_TRUST_PROXY", DEFAULTS.trustProxy),
    log: {
      enabled: readBool(env, "RELAY_LOG_ENABLED", DEFAULTS.logEnabled),
      level: readEnum(env, "RELAY_LOG_LEVEL", DEFAULTS.logLevel, [
        "error",
        "warn",
        "info",
        "debug",
        "trace",
      ]),
      format: readEnum(env, "RELAY_LOG_FORMAT", DEFAULTS.logFormat, [
        "json",
        "text",
      ]),
      destination: readString(env, "RELAY_LOG_DEST", DEFAULTS.logDestination),
      includeMeta: readBool(
        env,
        "RELAY_LOG_INCLUDE_META",
        DEFAULTS.logIncludeMeta,
      ),
    },
    adminToken: readString(env, "RELAY_ADMIN_TOKEN", DEFAULTS.adminToken),
    adminLocalhostOnly: readBool(
      env,
      "RELAY_ADMIN_LOCALHOST_ONLY",
      DEFAULTS.adminLocalhostOnly,
    ),
    adminUiEnabled: readBool(
      env,
      "RELAY_ADMIN_UI_ENABLED",
      DEFAULTS.adminUiEnabled,
    ),
    inviteTtlMs: readInt(
      env,
      "RELAY_INVITE_TTL_MS",
      DEFAULTS.inviteTtlMs,
      MIN_INVITE_TTL_MS,
      MAX_INVITE_TTL_MS,
    ),
    authProviders: readString(
      env,
      "RELAY_AUTH_PROVIDERS",
      DEFAULTS.authProviders,
    )
      .split(",")
      .map((value) => value.trim())
      .filter((value) => value !== ""),
  };
}
