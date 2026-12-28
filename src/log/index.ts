/**
 * Логирование: уровни, форматы и редакция секретов.
 *
 * По умолчанию логирование **выключено** и представлено no-op объектом: включение
 * только через переменные окружения. Это осознанный выбор — релей работает с
 * секретами (пароли, токены, credential), и «логировать всё всегда» опасно.
 *
 * Формат json — основной; text удобен для чтения в терминале. Перед выводом
 * контекст проходит через `redact()`: ключи, похожие на секреты, заменяются на
 * `[redacted]`. Содержимое кадров никогда не логируется — только метаданные.
 */

import { createWriteStream } from "node:fs";

/** Уровень логирования. */
export type LogLevel = "error" | "warn" | "info" | "debug" | "trace";

/** Формат вывода. */
export type LogFormat = "json" | "text";

/** Конфигурация логгера. */
export interface LogConfig {
  readonly enabled: boolean;
  readonly level: LogLevel;
  readonly format: LogFormat;
  /** `stdout`, `stderr` или путь к файлу (append). */
  readonly destination: string;
  /** Включать контекст (ip, userId, shareId) в вывод. */
  readonly includeMeta: boolean;
}

/** Дополнительный контекст события. */
export interface LogContext {
  readonly requestId?: string;
  readonly ip?: string;
  readonly userId?: string;
  readonly shareId?: string;
  readonly detail?: Readonly<Record<string, unknown>>;
}

/** Логгер. */
export interface Logger {
  error(event: string, message?: string, context?: LogContext): void;
  warn(event: string, message?: string, context?: LogContext): void;
  info(event: string, message?: string, context?: LogContext): void;
  debug(event: string, message?: string, context?: LogContext): void;
  trace(event: string, message?: string, context?: LogContext): void;
  /** Дочерний логгер с унаследованным контекстом. */
  child(context: LogContext): Logger;
}

const LEVEL_ORDER: Readonly<Record<LogLevel, number>> = {
  error: 0,
  warn: 1,
  info: 2,
  debug: 3,
  trace: 4,
};

/** Ключи, значения которых никогда не попадают в лог. */
const SENSITIVE_KEY_PATTERN =
  /(password|passwd|secret|token|credential|authorization|cookie|apikey|api_key)/iu;

/**
 * Рекурсивно заменить значения секретных ключей на `[redacted]`.
 * @param value - произвольное значение.
 * @returns копия с отредактированными секретами.
 */
export function redact(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => redact(item));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(
      value as Record<string, unknown>,
    )) {
      out[key] = SENSITIVE_KEY_PATTERN.test(key) ? "[redacted]" : redact(item);
    }
    return out;
  }
  return value;
}

/** Слить два контекста, не заводя ключей со значением `undefined`. */
function merge(
  base: LogContext | undefined,
  extra: LogContext | undefined,
): LogContext | undefined {
  if (base === undefined) return extra;
  if (extra === undefined) return base;
  const requestId = extra.requestId ?? base.requestId;
  const ip = extra.ip ?? base.ip;
  const userId = extra.userId ?? base.userId;
  const shareId = extra.shareId ?? base.shareId;
  const detail =
    base.detail === undefined && extra.detail === undefined
      ? undefined
      : { ...base.detail, ...extra.detail };
  return {
    ...(requestId === undefined ? {} : { requestId }),
    ...(ip === undefined ? {} : { ip }),
    ...(userId === undefined ? {} : { userId }),
    ...(shareId === undefined ? {} : { shareId }),
    ...(detail === undefined ? {} : { detail }),
  };
}

/** Разрешить назначение вывода в функцию записи строки. */
function resolveSink(destination: string): (line: string) => void {
  if (destination === "stdout") {
    return (line) => {
      process.stdout.write(line);
    };
  }
  if (destination === "" || destination === "stderr") {
    return (line) => {
      process.stderr.write(line);
    };
  }
  const stream = createWriteStream(destination, { flags: "a" });
  let broken = false;
  // Без обработчика 'error' недоступный файл (ENOENT/ENOSPC/EACCES) роняет
  // процесс необработанным событием потока. Один раз сообщаем в stderr и
  // дальше молча теряем строки — логи не должны быть причиной падения релея.
  stream.on("error", (error: Error) => {
    if (broken) return;
    broken = true;
    process.stderr.write(
      `relay log: cannot write ${destination}: ${error.message}\n`,
    );
  });
  return (line) => {
    if (broken) return;
    stream.write(line);
  };
}

/** Логгер, который ничего не делает. */
export const noopLogger: Logger = {
  error: () => undefined,
  warn: () => undefined,
  info: () => undefined,
  debug: () => undefined,
  trace: () => undefined,
  child: () => noopLogger,
};

/**
 * Создать логгер по конфигурации.
 * @param config - конфигурация логирования.
 * @returns логгер; при `enabled: false` — no-op.
 */
export function createLogger(config: LogConfig): Logger {
  if (!config.enabled) return noopLogger;

  const threshold = LEVEL_ORDER[config.level];
  const sink = resolveSink(config.destination);

  const write = (
    level: LogLevel,
    event: string,
    message: string | undefined,
    context: LogContext | undefined,
  ): void => {
    if (LEVEL_ORDER[level] > threshold) return;
    const ts = new Date().toISOString();
    const meta =
      config.includeMeta && context !== undefined
        ? (redact(context) as Record<string, unknown>)
        : {};
    if (config.format === "text") {
      const parts = [ts, level.toUpperCase(), event];
      if (message !== undefined && message !== "") parts.push(message);
      const extra =
        Object.keys(meta).length > 0 ? ` ${JSON.stringify(meta)}` : "";
      sink(`${parts.join(" ")}${extra}\n`);
      return;
    }
    const record: Record<string, unknown> = { ts, level, event };
    if (message !== undefined && message !== "") record["msg"] = message;
    for (const [key, value] of Object.entries(meta)) record[key] = value;
    sink(`${JSON.stringify(record)}\n`);
  };

  const make = (base: LogContext | undefined): Logger => ({
    error: (event, message, context) => {
      write("error", event, message, merge(base, context));
    },
    warn: (event, message, context) => {
      write("warn", event, message, merge(base, context));
    },
    info: (event, message, context) => {
      write("info", event, message, merge(base, context));
    },
    debug: (event, message, context) => {
      write("debug", event, message, merge(base, context));
    },
    trace: (event, message, context) => {
      write("trace", event, message, merge(base, context));
    },
    child: (childContext) => make(merge(base, childContext)),
  });

  return make(undefined);
}
