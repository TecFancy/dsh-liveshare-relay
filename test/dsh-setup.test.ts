/**
 * Тесты блока «Connect your DSH»: сниппет `cordis.patch.yml` и инструкция (§5).
 */

import { describe, expect, it } from "vitest";
import {
  DEFAULT_OWNER_STATE_FILE,
  DSH_PLUGIN_NAME,
  renderDshConfigSnippet,
  renderDshSetupInstructions,
} from "../src/admin/dsh-setup.js";

const alice = { subjectId: "alice" };

describe("renderDshConfigSnippet", () => {
  it("собирает патч с тройкой идентичности и путём состояния", () => {
    const snippet = renderDshConfigSnippet(alice, {
      publicUrl: "https://relay.example.test",
    });
    expect(snippet).toContain("- insert:");
    expect(snippet).toContain("id: liveshare-share-host");
    expect(snippet).toContain(`name: '${DSH_PLUGIN_NAME}'`);
    expect(snippet).toContain("ownerIdentityProvider: relay");
    expect(snippet).toContain("ownerIdentityTenant: default");
    expect(snippet).toContain("ownerIdentitySubject: alice");
    expect(snippet).toContain("allowedSubjectIds: []");
    expect(snippet).toContain(`ownerStateFile: ${DEFAULT_OWNER_STATE_FILE}`);
    expect(snippet).toContain("cordis.patch.yml");
  });

  it("не содержит адреса релея и секретов", () => {
    const snippet = renderDshConfigSnippet(alice, {
      publicUrl: "https://relay.example.test",
    });
    // Адрес релея вводится в диалоге Share и живёт в ownerStateFile (§5.2).
    expect(snippet).not.toContain("relayUrl");
    expect(snippet).not.toContain("relay.example.test");
    expect(snippet.toLowerCase()).not.toContain("password");
    expect(snippet.toLowerCase()).not.toContain("secret");
    expect(snippet.toLowerCase()).not.toContain("token");
  });

  it("подставляет свой ownerStateFile", () => {
    const snippet = renderDshConfigSnippet(alice, {
      ownerStateFile: "/Users/alice/.dsh/liveshare/owner-shares.json",
    });
    expect(snippet).toContain(
      "ownerStateFile: /Users/alice/.dsh/liveshare/owner-shares.json",
    );
    expect(snippet).not.toContain("<user>");
  });

  it("нестандартный subjectId квотируется как YAML-скаляр", () => {
    const snippet = renderDshConfigSnippet({ subjectId: "user@example.com" });
    // Простое значение — как есть; то, что ломает YAML (двоеточие), — строкой.
    expect(snippet).toContain("ownerIdentitySubject: user@example.com");
    const quoted = renderDshConfigSnippet({ subjectId: "bad: value" });
    expect(quoted).toContain('ownerIdentitySubject: "bad: value"');
  });

  it("путь с ведущей ~ квотируется: в YAML это null, а не домашний каталог", () => {
    const snippet = renderDshConfigSnippet(alice, {
      ownerStateFile: "~/.dsh/liveshare/owner-shares.json",
    });
    expect(snippet).toContain(
      'ownerStateFile: "~/.dsh/liveshare/owner-shares.json"',
    );
  });
});

describe("renderDshSetupInstructions", () => {
  it("содержит шаги включения плагина и патч", () => {
    const html = renderDshSetupInstructions(alice, {
      publicUrl: "https://relay.example.test",
    });
    expect(html).toContain(DSH_PLUGIN_NAME);
    expect(html).toContain("Add plugin");
    expect(html).toContain("Enable now");
    expect(html).toContain("dsh.profile.bundles");
    expect(html).toContain("- insert:");
    expect(html).toContain("ownerIdentitySubject: alice");
    expect(html).toContain("ownerStateFile");
    expect(html).toContain("Experimental plugins");
    expect(html).toContain("/__liveshare/owner-login");
  });

  it("показывает адрес релея и оговорки про keycloak и relayUrl", () => {
    const html = renderDshSetupInstructions(alice, {
      publicUrl: "https://relay.example.test",
    });
    expect(html).toContain(
      "the relay address <code>https://relay.example.test</code>",
    );
    expect(html).toContain("ownerIdentityProvider: keycloak");
    expect(html).toContain("there is no <code>relayUrl</code> field");
    expect(html).toContain("allowedSubjectIds");
    expect(html).toContain("owner-shares.json");
  });

  it("без publicUrl не подставляет пустой адрес", () => {
    const html = renderDshSetupInstructions(alice);
    expect(html).toContain("the relay address");
    expect(html).not.toContain("<code>undefined</code>");
    expect(html).not.toContain("relay address <code>");
  });

  it("экранирует данные владельца и URL", () => {
    const html = renderDshSetupInstructions(
      { subjectId: 'x"><script>alert(1)</script>' },
      { publicUrl: "https://relay.example.test/\"onmouseover=alert(1)" },
    );
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;");
    expect(html).not.toContain('"onmouseover=alert(1)');
    expect(html).toContain("&quot;onmouseover=alert(1)");
  });

  it("пустой subjectId не ломает разметку", () => {
    const html = renderDshSetupInstructions({ subjectId: "" });
    expect(html).toContain("ownerIdentitySubject:");
    expect(html).toContain("</section>");
  });
});
