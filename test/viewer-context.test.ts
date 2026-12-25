/**
 * viewer context（`GET /__liveshare/context`）回答体测试。
 *
 * 这些断言对应 DSH 0.2.2-rc.5 客户端真正读取的字段
 * （`src/client/viewer-context.ts` / `viewer-status.ts` / `viewer-capabilities.ts`）：
 * 404 之外的状态码都不能表达「已停止/已过期/无权」，只能靠 `capabilities.sessionModeReason`。
 */

import { describe, expect, it } from "vitest";
import {
  buildViewerContext,
  type ViewerContextFacts,
} from "../src/viewer/context.js";
import { checkAccess } from "../src/viewer/access.js";
import type { ShareRecord } from "../src/store/index.js";

const actor = {
  providerId: "relay",
  tenantId: "default",
  subjectId: "viewer-1",
};
const viewer = { actor, displayName: "Bob", userId: "bob" };

function makeShare(overrides: Partial<ShareRecord> = {}): ShareRecord {
  return {
    shareId: "share-1",
    ownerId: "owner-1",
    sessionId: "session-1",
    sessionTitle: "Test",
    accessMode: "open",
    sessionMode: "view",
    policy: "interactive",
    allowsFork: false,
    allowedSubjectIds: [],
    expiresAt: undefined,
    stopped: false,
    createdAt: 1_000,
    accessVersion: 1,
    ...overrides,
  };
}

function factsOf(
  share: ShareRecord,
  overrides: Partial<ViewerContextFacts> = {},
): ViewerContextFacts {
  return {
    share,
    access: checkAccess(share, actor, 2_000),
    online: true,
    ownerDisplayName: "Ruofei",
    ownerSubjectId: "owner-1",
    dshVersion: "0.2.2-rc.5",
    viewer,
    watchOnly: false,
    ...overrides,
  };
}

/** 把回答体当作可索引对象读字段。 */
function record(value: unknown): Record<string, unknown> {
  return value as Record<string, unknown>;
}

describe("buildViewerContext", () => {
  it("在线的可读分享：online=true、mode 取分享档位、不带结束原因", () => {
    const body = record(buildViewerContext(factsOf(makeShare())));
    const capabilities = record(body["capabilities"]);
    expect(capabilities["online"]).toBe(true);
    expect(capabilities["sessionMode"]).toBe("view");
    expect(capabilities["sessionModeReason"]).toBeUndefined();
    expect(body["ownerDisplayName"]).toBe("Ruofei");
    expect(body["ownerSubjectId"]).toBe("owner-1");
    expect(body["dshVersion"]).toBe("0.2.2-rc.5");
    expect(record(body["viewer"])).toEqual({
      subjectId: "viewer-1",
      displayName: "Bob",
    });
  });

  it("write 档位原样上报，不强制降级成 view", () => {
    const body = record(
      buildViewerContext(factsOf(makeShare({ sessionMode: "write" }))),
    );
    expect(record(body["capabilities"])["sessionMode"]).toBe("write");
  });

  it("已停止的分享用 200 + sessionModeReason=share-stopped 表达（客户端只认这个）", () => {
    const share = makeShare({ stopped: true });
    const body = record(
      buildViewerContext(
        factsOf(share, { access: checkAccess(share, actor, 2_000) }),
      ),
    );
    expect(record(body["capabilities"])["sessionModeReason"]).toBe(
      "share-stopped",
    );
  });

  it("已过期的分享用 sessionModeReason=share-expired 表达", () => {
    const share = makeShare({ expiresAt: 1_500 });
    const body = record(
      buildViewerContext(
        factsOf(share, { access: checkAccess(share, actor, 2_000) }),
      ),
    );
    expect(record(body["capabilities"])["sessionModeReason"]).toBe(
      "share-expired",
    );
  });

  it("selected 模式未授权用 sessionModeReason=viewer-not-authorized 表达", () => {
    const share = makeShare({
      accessMode: "selected",
      allowedSubjectIds: ["someone-else"],
    });
    const body = record(
      buildViewerContext(
        factsOf(share, { access: checkAccess(share, actor, 2_000) }),
      ),
    );
    expect(record(body["capabilities"])["sessionModeReason"]).toBe(
      "viewer-not-authorized",
    );
  });

  it("离线时 online=false，页面据此显示离线而不是无效链接", () => {
    const body = record(
      buildViewerContext(factsOf(makeShare(), { online: false })),
    );
    expect(record(body["capabilities"])["online"]).toBe(false);
  });

  it("缺失的展示字段不写成空串（客户端把空串当没有该字段）", () => {
    const body = record(
      buildViewerContext(
        factsOf(makeShare(), {
          ownerDisplayName: "",
          ownerSubjectId: "",
          dshVersion: undefined,
        }),
      ),
    );
    expect(body["ownerDisplayName"]).toBeUndefined();
    expect(body["ownerSubjectId"]).toBeUndefined();
    expect(body["dshVersion"]).toBeUndefined();
    expect(record(body["capabilities"])["ownerDisplayName"]).toBeUndefined();
  });

  it("fork 开关按 allowsFork 原样上报（旧版布尔语义）", () => {
    expect(
      record(
        record(buildViewerContext(factsOf(makeShare({ allowsFork: true }))))[
          "capabilities"
        ],
      )["fork"],
    ).toBe(true);
    expect(
      record(
        record(buildViewerContext(factsOf(makeShare({ allowsFork: false }))))[
          "capabilities"
        ],
      )["fork"],
    ).toBe(false);
  });

  it("интерактивный шар без ограничения роли: policy=interactive, watchOnly=false", () => {
    const body = record(
      buildViewerContext(factsOf(makeShare({ policy: "interactive" }))),
    );
    const capabilities = record(body["capabilities"]);
    expect(capabilities["policy"]).toBe("interactive");
    expect(capabilities["watchOnly"]).toBe(false);
  });

  it("шар watch-only: policy=watch-only, watchOnly=true (страница предупредит заранее)", () => {
    const body = record(
      buildViewerContext(
        factsOf(makeShare({ policy: "watch-only" }), { watchOnly: true }),
      ),
    );
    const capabilities = record(body["capabilities"]);
    expect(capabilities["policy"]).toBe("watch-only");
    expect(capabilities["watchOnly"]).toBe(true);
  });

  it("интерактивный шар, но роль без canInteract: policy=interactive, watchOnly=true", () => {
    const body = record(
      buildViewerContext(
        factsOf(makeShare({ policy: "interactive" }), { watchOnly: true }),
      ),
    );
    const capabilities = record(body["capabilities"]);
    // Политика остаётся интерактивной: зрителю показываем «ограничение учётной записи»,
    // а не «политику доступа к сеансу» (тексты разные).
    expect(capabilities["policy"]).toBe("interactive");
    expect(capabilities["watchOnly"]).toBe(true);
  });

  it("拒绝/结束状态只回「为什么不能看」和读者自己，不泄露分享者事实", () => {
    const cases = [
      [makeShare({ stopped: true }), "share-stopped"],
      [makeShare({ expiresAt: 1_500 }), "share-expired"],
      [
        makeShare({
          accessMode: "selected",
          allowedSubjectIds: ["someone-else"],
        }),
        "viewer-not-authorized",
      ],
    ] as const;
    for (const [share, expectedReason] of cases) {
      const body = record(
        buildViewerContext(
          factsOf(share, { access: checkAccess(share, actor, 2_000) }),
        ),
      );
      const capabilities = record(body["capabilities"]);
      expect(capabilities["sessionModeReason"]).toBe(expectedReason);
      expect(capabilities["sessionMode"]).toBe("view");
      // 这些字段对无权读者没有意义，redacted 回答里不该出现
      expect(capabilities["online"]).toBeUndefined();
      expect(capabilities["ownerDisplayName"]).toBeUndefined();
      expect(capabilities["fork"]).toBeUndefined();
      // Политика и watchOnly — тоже: без доступа к сеансу нечего предупреждать
      expect(capabilities["policy"]).toBeUndefined();
      expect(capabilities["watchOnly"]).toBeUndefined();
      expect(body["ownerDisplayName"]).toBeUndefined();
      expect(body["ownerSubjectId"]).toBeUndefined();
      expect(body["dshVersion"]).toBeUndefined();
      // 读者自己的身份仍然需要（页面用它显示「你」是谁）
      expect(record(body["viewer"])).toEqual({
        subjectId: "viewer-1",
        displayName: "Bob",
      });
    }
  });

  it("不向读者泄露白名单、内部 ACL 版本号和会话 id", () => {
    const body = buildViewerContext(factsOf(makeShare()));
    const serialized = JSON.stringify(body);
    expect(serialized).not.toContain("session-1");
    expect(serialized).not.toContain("accessVersion");
    expect(serialized).not.toContain("allowedSubjectIds");
    expect(serialized).not.toContain("gatewayToken");
  });
});
