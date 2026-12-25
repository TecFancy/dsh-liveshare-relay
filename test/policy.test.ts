/**
 * Тесты политики шара `interactive`/`watch-only` и классификации viewer RPC.
 *
 * Это «мозг» фильтра: именно здесь решается, какой запрос дропнуть в watch-only.
 * Ошибка тут — либо тихая дыра (интерактив проходит), либо сломанный просмотр
 * (дропается чтение), поэтому покрываем оба направления.
 */

import { describe, expect, it } from "vitest";
import {
  callEndpointOf,
  effectiveWatchOnly,
  isInteractiveViewerCall,
  isReadOnlyViewerRequest,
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

describe("callEndpointOf", () => {
  it("вынимает эндпоинт из пути carrier'а", () => {
    expect(callEndpointOf("/api/session/prompt")).toBe("session/prompt");
    expect(callEndpointOf("/api/session/list")).toBe("session/list");
    expect(callEndpointOf("/api/present.host")).toBe("present.host");
  });

  it("отбрасывает query-строку и лишние слэши", () => {
    expect(callEndpointOf("/api/session/prompt?shareId=x")).toBe(
      "session/prompt",
    );
    expect(callEndpointOf("/api/session/prompt/")).toBe("session/prompt");
    expect(callEndpointOf("/api//session/cancel")).toBe("session/cancel");
  });

  it("возвращает undefined, если /api/ в пути нет", () => {
    expect(callEndpointOf("/prompt")).toBeUndefined();
    expect(callEndpointOf("session/prompt")).toBeUndefined();
    expect(callEndpointOf("/open-in-app/apps")).toBeUndefined();
    expect(callEndpointOf("")).toBeUndefined();
  });
});

describe("isInteractiveViewerCall", () => {
  it("блокирует ввод в сессию", () => {
    expect(isInteractiveViewerCall("/api/session/prompt")).toBe(true);
    expect(isInteractiveViewerCall("/api/session/cancel")).toBe(true);
  });

  it("не трогает чтение и прочие эндпоинты", () => {
    expect(isInteractiveViewerCall("/api/session/list")).toBe(false);
    expect(isInteractiveViewerCall("/api/session/state")).toBe(false);
    expect(isInteractiveViewerCall("/api/session/page")).toBe(false);
    expect(isInteractiveViewerCall("/api/session/fork")).toBe(false);
    expect(isInteractiveViewerCall("/prompt")).toBe(false);
    expect(isInteractiveViewerCall("")).toBe(false);
  });
});

describe("isReadOnlyViewerRequest", () => {
  it("разрешает каналы чтения потока", () => {
    expect(isReadOnlyViewerRequest("stream-open", "")).toBe(true);
    expect(isReadOnlyViewerRequest("stream-next", "")).toBe(true);
    expect(isReadOnlyViewerRequest("stream-cancel", "")).toBe(true);
  });

  it("разрешает чтение сессий, которое идёт через call", () => {
    expect(isReadOnlyViewerRequest("call", "/api/session/list")).toBe(true);
    expect(isReadOnlyViewerRequest("call", "/api/session/state")).toBe(true);
    expect(isReadOnlyViewerRequest("call", "/api/session/page")).toBe(true);
    expect(isReadOnlyViewerRequest("call", "/api/commands/list")).toBe(true);
    // page-origin чтения carrier'а: /api/present.host и /open-in-app/apps
    expect(isReadOnlyViewerRequest("call", "/api/present.host")).toBe(true);
    expect(isReadOnlyViewerRequest("call", "/open-in-app/apps")).toBe(true);
    expect(isReadOnlyViewerRequest("call", "")).toBe(true);
  });

  it("дропает call-ввод в сессию", () => {
    expect(isReadOnlyViewerRequest("call", "/api/session/prompt")).toBe(false);
    expect(isReadOnlyViewerRequest("call", "/api/session/cancel")).toBe(false);
  });

  it("считает не-чтением всё неизвестное (fail closed)", () => {
    expect(isReadOnlyViewerRequest("asset", "")).toBe(false);
    expect(isReadOnlyViewerRequest("", "")).toBe(false);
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
