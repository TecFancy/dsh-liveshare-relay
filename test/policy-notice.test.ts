/**
 * Тесты текстов «политики доступа к сеансу» и скрипта баннера.
 *
 * Здесь ловим три вещи, которые легко сломать незаметно:
 * 1) форму кода отказа — carrier принимает `code` только по своему `codeShaped`,
 *    иначе зритель снова увидит «Relay answered HTTP 403»;
 * 2) экранирование при вставке скрипта в `<head>` — `</script>` в данных не должен
 *    закрывать тег (иначе это XSS на зрительской странице);
 * 3) цвета баннера — только существующие токены DSH с системным fallback, иначе
 *    в тёмной теме получается белый текст на белой плашке (см. план 11).
 */

import { describe, expect, it } from "vitest";
import { injectHeadScripts } from "../src/viewer/page.js";
import {
  denyTexts,
  directoryPolicyTexts,
  policyBannerTexts,
  VIEWER_POLICY_NOTICE_ID,
  viewerLocaleFromAcceptLanguage,
  WATCH_ONLY_DENIED_CODE,
} from "../src/viewer/messages.js";
import { viewerPolicyNoticeScript } from "../src/viewer/policy-notice.js";

describe("viewerLocaleFromAcceptLanguage", () => {
  it("без заголовка и для `*` — английский", () => {
    expect(viewerLocaleFromAcceptLanguage(undefined)).toBe("en");
    expect(viewerLocaleFromAcceptLanguage("")).toBe("en");
    expect(viewerLocaleFromAcceptLanguage("*")).toBe("en");
  });

  it("берёт поддерживаемый язык по префиксу тега", () => {
    expect(viewerLocaleFromAcceptLanguage("ru-RU,ru;q=0.9,en;q=0.8")).toBe("ru");
    expect(viewerLocaleFromAcceptLanguage("zh-CN,zh;q=0.9")).toBe("zh");
    expect(viewerLocaleFromAcceptLanguage("en-GB")).toBe("en");
  });

  it("учитывает вес q: язык с большим q побеждает, даже если он второй", () => {
    expect(viewerLocaleFromAcceptLanguage("en;q=0.3,ru;q=0.9")).toBe("ru");
    expect(viewerLocaleFromAcceptLanguage("ru;q=0,zh;q=0.5")).toBe("zh");
  });

  it("неподдерживаемые языки пропускаются", () => {
    expect(viewerLocaleFromAcceptLanguage("de-DE,fr;q=0.8")).toBe("en");
    expect(viewerLocaleFromAcceptLanguage("de-DE,ru;q=0.7")).toBe("ru");
  });

  it("fallback задаётся вызывающим (каталог — zh, отказ RPC — en)", () => {
    expect(viewerLocaleFromAcceptLanguage("*", "zh")).toBe("zh");
    expect(viewerLocaleFromAcceptLanguage(undefined, "zh")).toBe("zh");
    expect(viewerLocaleFromAcceptLanguage("de-DE", "zh")).toBe("zh");
    // Явно выбранный язык важнее fallback'а
    expect(viewerLocaleFromAcceptLanguage("ru-RU", "zh")).toBe("ru");
  });
});

describe("тексты политики доступа к сеансу", () => {
  it("во всех трёх локалях есть баннер, отказ и бейдж", () => {
    for (const locale of ["ru", "en", "zh"] as const) {
      const banner = policyBannerTexts(locale);
      expect(banner.policy.length).toBeGreaterThan(0);
      expect(banner.account.length).toBeGreaterThan(0);
      expect(banner.policy).not.toBe(banner.account);
      const deny = denyTexts(locale);
      expect(deny.policy.length).toBeGreaterThan(0);
      expect(deny.account.length).toBeGreaterThan(0);
      expect(deny.policy).not.toBe(deny.account);
      const directory = directoryPolicyTexts(locale);
      expect(directory.badge.length).toBeGreaterThan(0);
      expect(directory.title.length).toBeGreaterThan(0);
    }
  });

  it("пользовательские тексты без жаргона watch-only/interactive", () => {
    for (const locale of ["ru", "en", "zh"] as const) {
      const serialized = JSON.stringify([
        policyBannerTexts(locale),
        denyTexts(locale),
        directoryPolicyTexts(locale),
      ]);
      expect(serialized.toLowerCase()).not.toContain("watch-only");
      expect(serialized.toLowerCase()).not.toContain("watch_only");
      expect(serialized.toLowerCase()).not.toContain("interactive");
    }
  });

  it("русские тексты говорят «политика доступа к сеансу» и «Только просмотр»", () => {
    expect(policyBannerTexts("ru").policy).toContain(
      "политика доступа к сеансу «Только просмотр»",
    );
    expect(denyTexts("ru").account).toContain("учётная запись");
  });
});

describe("WATCH_ONLY_DENIED_CODE", () => {
  it("проходит codeShaped carrier'а (иначе деградирует до liveshare/relay-error)", () => {
    // Тот же шаблон, что в `viewer-carrier.ts` protocol-пакета.
    const codeShaped = /^[a-z][a-z0-9-]*(\/[a-z0-9-]+)*$/u;
    expect(codeShaped.test(WATCH_ONLY_DENIED_CODE)).toBe(true);
    // Контроль: прежний код с подчёркиваниями шаблон не проходил.
    expect(codeShaped.test("watch_only_denied")).toBe(false);
  });
});

describe("viewerPolicyNoticeScript", () => {
  const scriptOf = (
    shareId: string,
    watchOnly: boolean,
    policy: "interactive" | "watch-only",
  ): string =>
    viewerPolicyNoticeScript({ basePath: "", shareId, policy, watchOnly });

  it("зашивает стартовые флаги и id элемента", () => {
    const script = scriptOf("share-1", true, "watch-only");
    expect(script).toContain(`"id":"${VIEWER_POLICY_NOTICE_ID}"`);
    expect(script).toContain('"shareId":"share-1"');
    expect(script).toContain('"watchOnly":true');
    expect(script).toContain('"policy":"watch-only"');
  });

  it("содержит тексты всех трёх локалей (язык выбирается на клиенте по <html lang>)", () => {
    const script = scriptOf("share-1", true, "watch-only");
    for (const locale of ["ru", "en", "zh"] as const) {
      expect(script).toContain(
        JSON.stringify(policyBannerTexts(locale).policy),
      );
      expect(script).toContain(
        JSON.stringify(policyBannerTexts(locale).account),
      );
    }
  });

  it("сгенерированный скрипт — синтаксически корректный JS", () => {
    const script = scriptOf("share-1", true, "watch-only");
    // Конфиг зашивается JSON-ом: ошибка в шаблоне проявилась бы только в браузере.
    expect(() => new Function(script)).not.toThrow();
  });

  it("экранирует `<`: `</script>` в данных не закрывает тег", () => {
    const shareId = 'x</script><script>alert("pwn")</script>';
    const script = scriptOf(shareId, true, "watch-only");
    expect(script).not.toContain("</script");
    expect(script).not.toContain("<script");
    expect(script).toContain("\\u003c/script>");
  });

  it("цвета — парой токенов DSH с системным fallback (тёмная тема читаема)", () => {
    const script = scriptOf("share-1", true, "watch-only");
    expect(script).toContain("var(--dsw-alias-bg-layer-2, Canvas)");
    expect(script).toContain("var(--dsw-alias-label-primary, CanvasText)");
    expect(script).toContain("var(--dsw-alias-border-l2, CanvasText)");
    // Используются ровно эти три токена — все они есть в design-platform.css.
    // Токена для «приподнятого» фона (--dsw-alias-bg-elevated) в палитре нет:
    // фон падал в #fff, а label-primary в тёмной теме светлый — белое на белом.
    const used = Array.from(
      new Set(script.match(/var\(--dsw-alias-[a-z0-9-]+/gu) ?? []),
    ).sort();
    expect(used).toEqual([
      "var(--dsw-alias-bg-layer-2",
      "var(--dsw-alias-border-l2",
      "var(--dsw-alias-label-primary",
    ]);
    expect(script).not.toContain("--dsw-alias-bg-elevated");
    // Инлайновых hex-цветов в фоне баннера быть не должно: иначе тема
    // перестанет переключаться без перезагрузки.
    expect(script).not.toMatch(/background[^;]*#[0-9a-f]{3,6}/i);
  });
});

describe("injectHeadScripts", () => {
  it("вставляет скрипты в head в заданном порядке", () => {
    const html = injectHeadScripts(
      '<html><head><meta charset="utf-8"></head><body>hi</body></html>',
      ["first()", "second()"],
    );
    const first = html.indexOf("<script>first()</script>");
    const second = html.indexOf("<script>second()</script>");
    expect(first).toBeGreaterThan(-1);
    expect(second).toBeGreaterThan(first);
    expect(html).toContain("<body>hi</body>");
  });

  it("экранирует </script внутри скрипта (любой регистр)", () => {
    const html = injectHeadScripts("<html><head></head></html>", [
      'var a = "</SCRIPT>";',
    ]);
    // Замена нормализует регистр: главное — тег не закрывается раньше времени.
    expect(html).not.toContain("</SCRIPT");
    expect(html).toContain('<script>var a = "<\\/script>";</script>');
  });

  it("без head ставит скрипты перед разметкой", () => {
    const html = injectHeadScripts("<body>x</body>", ["a()", "b()"]);
    expect(html.startsWith("<script>a()</script><script>b()</script>")).toBe(
      true,
    );
  });
});
