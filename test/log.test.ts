/**
 * Тесты логирования: no-op по умолчанию, фильтрация по уровню, редакция секретов.
 */

import { describe, expect, it, vi, afterEach } from "vitest";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createLogger, redact, type LogConfig } from "../src/log/index.js";

const BASE: LogConfig = {
  enabled: true,
  level: "info",
  format: "json",
  destination: "stderr",
  includeMeta: true,
};

function captureStderr(fn: () => void): string {
  let captured = "";
  const spy = vi.spyOn(process.stderr, "write").mockImplementation(((
    chunk: unknown,
  ) => {
    captured += String(chunk);
    return true;
  }) as never);
  try {
    fn();
  } finally {
    spy.mockRestore();
  }
  return captured;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("redact", () => {
  it("заменяет секретные ключи, сохраняя остальные", () => {
    expect(
      redact({ userId: "alice", password: "hunter2", nested: { token: "x" } }),
    ).toEqual({
      userId: "alice",
      password: "[redacted]",
      nested: { token: "[redacted]" },
    });
  });

  it("обрабатывает массивы", () => {
    expect(redact([{ secret: "a" }, { ok: 1 }])).toEqual([
      { secret: "[redacted]" },
      { ok: 1 },
    ]);
  });
});

describe("createLogger", () => {
  it("выключенный логгер ничего не пишет", () => {
    const output = captureStderr(() => {
      const logger = createLogger({ ...BASE, enabled: false });
      logger.error("relay.error");
      logger.info("relay.info");
    });
    expect(output).toBe("");
  });

  it("фильтрует по уровню", () => {
    const output = captureStderr(() => {
      const logger = createLogger({ ...BASE, level: "warn" });
      logger.debug("relay.debug");
      logger.warn("relay.warn");
    });
    expect(output).toContain("relay.warn");
    expect(output).not.toContain("relay.debug");
  });

  it("редактирует секреты в контексте", () => {
    const output = captureStderr(() => {
      const logger = createLogger(BASE);
      logger.info("auth", "login", {
        userId: "alice",
        detail: { password: "hunter2" },
      });
    });
    expect(output).toContain("alice");
    expect(output).not.toContain("hunter2");
    expect(output).toContain("[redacted]");
  });

  it("пишет в текстовом формате", () => {
    const output = captureStderr(() => {
      const logger = createLogger({ ...BASE, format: "text" });
      logger.info("relay.start", "hello");
    });
    expect(output).toContain("INFO");
    expect(output).toContain("relay.start");
    expect(output).toContain("hello");
  });

  it("дочерний логгер наследует контекст", () => {
    const output = captureStderr(() => {
      const logger = createLogger(BASE).child({ shareId: "share-1" });
      logger.info("share.event");
    });
    expect(output).toContain("share-1");
  });

  it("недоступный файл лога не роняет процесс: одно сообщение и дальше тишина", async () => {
    const destination = join(
      tmpdir(),
      `relay-missing-${String(Date.now())}`,
      "relay.log",
    );
    const captured: string[] = [];
    const spy = vi
      .spyOn(process.stderr, "write")
      .mockImplementation(((chunk: unknown) => {
        captured.push(String(chunk));
        return true;
      }) as never);
    try {
      const logger = createLogger({ ...BASE, destination });
      // Серия записей в битый поток не должна превращаться в серию ошибок.
      logger.error("relay.one");
      logger.error("relay.two");
      logger.error("relay.three");
      await new Promise((resolve) => setTimeout(resolve, 100));
    } finally {
      spy.mockRestore();
    }
    const output = captured.join("");
    expect(output).toContain(`cannot write ${destination}`);
    expect(output.match(/cannot write/gu)).toHaveLength(1);
  });
});
