/**
 * Тесты политики шара `interactive`/`watch-only` и классификации viewer RPC.
 *
 * Это «мозг» фильтра: именно здесь решается, какой op дропнуть в watch-only.
 * Ошибка тут — либо тихая дыра (интерактив проходит), либо сломанный просмотр
 * (дропается чтение), поэтому покрываем оба направления.
 */

import { describe, expect, it } from "vitest";
import {
  effectiveWatchOnly,
  isReadOnlyViewerOp,
  parseSharePolicy,
} from "../src/viewer/policy.js";

describe("parseSharePolicy", () => {
  it("принимает оба допустимых значения", () => {
    expect(parseSharePolicy("interactive")).toBe("interactive");
    expect(parseSharePolicy("watch-only")).toBe("watch-only");
  });

  it("отвергает неизвестные значения (fail closed)", () => {
    expect(parseSharePolicy("")).toBeUndefined();
    expect(parseSharePolicy("read-only")).toBeUndefined();
    expect(parseSharePolicy("WATCH-ONLY")).toBeUndefined();
    expect(parseSharePolicy("interactive ")).toBeUndefined();
  });
});

describe("isReadOnlyViewerOp", () => {
  it("разрешает каналы чтения потока", () => {
    expect(isReadOnlyViewerOp("stream-open")).toBe(true);
    expect(isReadOnlyViewerOp("stream-next")).toBe(true);
    expect(isReadOnlyViewerOp("stream-cancel")).toBe(true);
  });

  it("считает интерактивными call и всё неизвестное", () => {
    expect(isReadOnlyViewerOp("call")).toBe(false);
    expect(isReadOnlyViewerOp("asset")).toBe(false);
    expect(isReadOnlyViewerOp("")).toBe(false);
  });
});

describe("effectiveWatchOnly", () => {
  it("watch-only шар фильтрует даже интерактивного пользователя", () => {
    expect(effectiveWatchOnly("watch-only", true)).toBe(true);
  });

  it("интерактивный шар пропускает пользователя с canInteract", () => {
    expect(effectiveWatchOnly("interactive", true)).toBe(false);
  });

  it("роль watch-only (canInteract=false) фильтрует даже интерактивный шар", () => {
    expect(effectiveWatchOnly("interactive", false)).toBe(true);
  });

  it("banned тоже не получает canInteract и попадает под фильтр", () => {
    // capabilitiesOf(['banned']).canInteract === false, поэтому тот же путь
    expect(effectiveWatchOnly("interactive", false)).toBe(true);
    expect(effectiveWatchOnly("watch-only", false)).toBe(true);
  });
});
