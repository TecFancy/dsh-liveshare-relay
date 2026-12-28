/**
 * viewer 层测试：资源白名单、ACL、RPC 转发。
 */

import { describe, expect, it } from "vitest";
import { isViewerAssetPath } from "../src/viewer/page.js";
import { checkAccess, statusForReason } from "../src/viewer/access.js";
import { renderShareDirectory } from "../src/viewer/directory.js";
import { directoryPolicyTexts } from "../src/viewer/messages.js";
import type { ShareRecord } from "../src/store/index.js";

const actor = {
  providerId: "relay",
  tenantId: "default",
  subjectId: "viewer-1",
};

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

describe("isViewerAssetPath（与 owner 侧规则一致）", () => {
  it("允许文档本身", () => {
    expect(isViewerAssetPath("")).toBe(true);
    expect(isViewerAssetPath("index.html")).toBe(true);
  });

  it("允许 assets/ 和 plugins/ 前缀", () => {
    expect(isViewerAssetPath("assets/main.js")).toBe(true);
    expect(isViewerAssetPath("plugins/pkg/client.js")).toBe(true);
  });

  it("允许三个顶层文件", () => {
    expect(isViewerAssetPath("manifest.webmanifest")).toBe(true);
    expect(isViewerAssetPath("favicon.svg")).toBe(true);
    expect(isViewerAssetPath("favicon-dark.svg")).toBe(true);
  });

  it("拒绝源映射（防止泄露 owner 源码）", () => {
    expect(isViewerAssetPath("assets/main.js.map")).toBe(false);
    expect(isViewerAssetPath("plugins/pkg/client.js.map")).toBe(false);
    expect(isViewerAssetPath("assets/main.js.map?x=1")).toBe(false);
  });

  it("拒绝编码后的源映射", () => {
    expect(isViewerAssetPath("assets/main.js%2emap")).toBe(false);
  });

  it("拒绝其他顶层文件", () => {
    expect(isViewerAssetPath("package.json")).toBe(false);
    expect(isViewerAssetPath("secret.txt")).toBe(false);
    expect(isViewerAssetPath("favicon.svg.map")).toBe(false);
  });

  it("拒绝路径穿越", () => {
    expect(isViewerAssetPath("../etc/passwd")).toBe(false);
    expect(isViewerAssetPath("assets/../../etc/passwd")).toBe(false);
  });
});

describe("checkAccess", () => {
  it("不存在的分享返回 share-not-found", () => {
    expect(checkAccess(undefined, actor, 2_000)).toEqual({
      ok: false,
      reason: "share-not-found",
    });
  });

  it("已停止的分享返回 share-stopped", () => {
    const result = checkAccess(makeShare({ stopped: true }), actor, 2_000);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toBe("share-stopped");
  });

  it("已过期的分享返回 share-expired", () => {
    const result = checkAccess(makeShare({ expiresAt: 1_500 }), actor, 2_000);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toBe("share-expired");
  });

  it("未过期的分享通过", () => {
    const result = checkAccess(makeShare({ expiresAt: 3_000 }), actor, 2_000);
    expect(result.ok).toBe(true);
  });

  it("open 模式允许任何已认证用户", () => {
    const result = checkAccess(makeShare({ accessMode: "open" }), actor, 2_000);
    expect(result.ok).toBe(true);
  });

  it("selected 模式拒绝不在白名单的用户", () => {
    const share = makeShare({
      accessMode: "selected",
      allowedSubjectIds: ["relay:default:other"],
    });
    const result = checkAccess(share, actor, 2_000);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toBe("access-denied");
  });

  it("selected 模式允许在白名单的用户", () => {
    const share = makeShare({
      accessMode: "selected",
      allowedSubjectIds: ["relay:default:viewer-1"],
    });
    expect(checkAccess(share, actor, 2_000).ok).toBe(true);
  });

  it("selected 模式空白名单拒绝所有人", () => {
    const share = makeShare({ accessMode: "selected", allowedSubjectIds: [] });
    expect(checkAccess(share, actor, 2_000).ok).toBe(false);
  });

  it("身份不可用的 actor 被拒绝", () => {
    const share = makeShare({
      accessMode: "selected",
      allowedSubjectIds: ["relay:default:viewer-1"],
    });
    const badActor = {
      providerId: "",
      tenantId: "default",
      subjectId: "viewer-1",
    };
    expect(checkAccess(share, badActor, 2_000).ok).toBe(false);
  });
});

function makeEntry(policy: ShareRecord["policy"]) {
  return {
    shareId: "share-1",
    title: "Сеанс",
    online: true,
    createdAt: 1_000,
    policy,
  };
}

describe("renderShareDirectory (бейдж политики доступа к сеансу)", () => {
  it("watch-only помечается бейджем с подсказкой", () => {
    const html = renderShareDirectory("Alice", [makeEntry("watch-only")], "ru");
    expect(html).toContain('<span class="policy"');
    expect(html).toContain(directoryPolicyTexts("ru").badge);
    expect(html).toContain(directoryPolicyTexts("ru").title);
  });

  it("interactive без бейджа", () => {
    const html = renderShareDirectory(
      "Alice",
      [makeEntry("interactive")],
      "ru",
    );
    expect(html).not.toContain('class="policy"');
  });

  it("локаль по умолчанию — китайская (страница сама lang=zh-CN)", () => {
    const html = renderShareDirectory("Alice", [makeEntry("watch-only")]);
    expect(html).toContain(directoryPolicyTexts("zh").badge);
  });

  it("название сеанса экранируется (бейдж не повод ослаблять escape)", () => {
    const html = renderShareDirectory(
      "Alice",
      [{ ...makeEntry("watch-only"), title: "<img src=x onerror=alert(1)>" }],
      "ru",
    );
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
  });
});

describe("statusForReason", () => {
  it("映射到正确的 HTTP 状态码", () => {
    expect(statusForReason("share-not-found")).toBe(404);
    expect(statusForReason("share-stopped")).toBe(410);
    expect(statusForReason("share-expired")).toBe(410);
    expect(statusForReason("access-denied")).toBe(403);
  });
});
