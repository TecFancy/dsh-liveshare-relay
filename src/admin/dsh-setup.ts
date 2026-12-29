/**
 * Блок «Connect your DSH»: сниппет `cordis.patch.yml` и инструкция для owner.
 *
 * DSH-плагин `@deepseek-ai/dsh-experimental-liveshare` матчит владельца по тройке
 * `ownerIdentityProvider/ownerIdentityTenant/ownerIdentitySubject`; релей всегда
 * выпускает owner-credential с `providerId="relay"`, `tenantId="default"` и
 * `subjectId` пользователя (§5.2). Сниппет собирается из тех же констант
 * (`src/auth/identity.ts`), поэтому не может разойтись с тем, что релей реально
 * проверяет.
 *
 * Блок показывается только владельцу (роль `owner`): профиль (§6), страница
 * успеха регистрации (через `?welcome=1`) и карточка пользователя в панели (§7).
 */

import { RELAY_IDENTITY_PROVIDER, RELAY_IDENTITY_TENANT } from "../auth/identity.js";
import type { StoredUser } from "../store/index.js";
import { escapeHtml } from "./ui/html.js";

/** Имя npm-пакета плагина DSH LiveShare. */
export const DSH_PLUGIN_NAME = "@deepseek-ai/dsh-experimental-liveshare";

/** Значение `ownerStateFile` по умолчанию: абсолютный путь с подсказкой. */
export const DEFAULT_OWNER_STATE_FILE =
  "/home/<user>/.dsh/liveshare/owner-shares.json";

/** Пользователь, для которого собирается блок: нужен только `subjectId`. */
export type DshSetupUser = Pick<StoredUser, "subjectId">;

/** Опции сниппета и инструкции. */
export interface DshSetupOptions {
  /** Путь `ownerStateFile`; по умолчанию {@link DEFAULT_OWNER_STATE_FILE}. */
  readonly ownerStateFile?: string;
  /** Публичный URL релея: показывается в инструкции, в конфиг не входит. */
  readonly publicUrl?: string;
}

/** Скаляр, который можно писать в YAML без кавычек. */
const PLAIN_YAML_SCALAR = /^[A-Za-z0-9][A-Za-z0-9_.@-]*$/u;

/**
 * Путь, который можно писать в YAML без кавычек.
 *
 * Начинается с `/`, буквы, цифры или `<` (плейсхолдер вида `<user>`) — ведущая
 * `~` запрещена: в YAML это null, а не домашний каталог (поэтому абсолютный путь
 * в сниппете обязателен, §5.2).
 */
const PLAIN_YAML_PATH = /^[A-Za-z0-9_/<>][A-Za-z0-9_/<>.-]*$/u;

/**
 * Записать скаляр в YAML: простое значение — как есть, остальное — JSON-строкой.
 * @param value - значение.
 * @returns YAML-скаляр.
 */
function yamlScalar(value: string): string {
  return PLAIN_YAML_SCALAR.test(value) ? value : JSON.stringify(value);
}

/**
 * Записать путь в YAML: простой абсолютный путь — как есть, остальное — строкой.
 * @param value - путь.
 * @returns YAML-скаляр.
 */
function yamlPath(value: string): string {
  return PLAIN_YAML_PATH.test(value) ? value : JSON.stringify(value);
}

/**
 * Сниппет `cordis.patch.yml` (чистый YAML-текст).
 *
 * В сниппете только `subjectId` и путь к `ownerStateFile`: адреса релея здесь
 * нет (его вводят в диалоге Share, поля `relayUrl` в конфиге не существует),
 * секретов тоже. `allowedSubjectIds` остаётся пустым: кому можно смотреть шары,
 * решает релей, а не локальный конфиг.
 * @param user - владелец (нужен `subjectId`).
 * @param options - путь `ownerStateFile`.
 * @returns YAML-фрагмент для вставки в профиль.
 */
export function renderDshConfigSnippet(
  user: DshSetupUser,
  options: DshSetupOptions = {},
): string {
  const stateFile = options.ownerStateFile ?? DEFAULT_OWNER_STATE_FILE;
  return [
    "# ~/.dsh/profiles/<profile>/cordis.patch.yml",
    "- insert:",
    "    - id: liveshare-share-host",
    `      name: '${DSH_PLUGIN_NAME}'`,
    "      config:",
    `        ownerIdentityProvider: ${RELAY_IDENTITY_PROVIDER}`,
    `        ownerIdentityTenant: ${RELAY_IDENTITY_TENANT}`,
    `        ownerIdentitySubject: ${yamlScalar(user.subjectId)}`,
    "        allowedSubjectIds: []",
    `        ownerStateFile: ${yamlPath(stateFile)}`,
  ].join("\n");
}

/**
 * Инструкция «Connect your DSH» (HTML-блок для страницы).
 *
 * Порядок шагов — как в §5.3–§5.4: включить плагин (менеджер плагинов, профиль
 * или патч), вставить сниппет, войти в диалоге Share. Строки про адрес релея,
 * `ownerStateFile` и замену `keycloak` обязательны: без них пользователь ищет в
 * конфиге поле `relayUrl`, которого нет.
 * @param user - владелец (нужен `subjectId`).
 * @param options - путь `ownerStateFile` и публичный URL релея.
 * @returns HTML (`<section class="dsh-setup">`).
 */
export function renderDshSetupInstructions(
  user: DshSetupUser,
  options: DshSetupOptions = {},
): string {
  const snippet = escapeHtml(renderDshConfigSnippet(user, options));
  const relayAddress =
    options.publicUrl === undefined || options.publicUrl === ""
      ? "the relay address"
      : `the relay address <code>${escapeHtml(options.publicUrl)}</code>`;
  return `<section class="dsh-setup">
<h2>Connect your DSH</h2>
<p class="lede">Your account can authorize a Harness host. Add the LiveShare plugin to your DSH profile to publish shares through this relay.</p>
<h3>1. Enable the plugin</h3>
<p>Any of these three ways works — pick the one that fits:</p>
<ol>
<li>In DSH open <strong>Plugins</strong> → <strong>Add plugin</strong>, enter <code>${DSH_PLUGIN_NAME}</code> and press <strong>Enable now</strong>. The package ships with DSH, but no profile selects it until you enable it.</li>
<li>Add <code>"${DSH_PLUGIN_NAME}"</code> to <code>dsh.profile.bundles</code> in <code>$DSH_HOME/profiles/&lt;profile&gt;/package.json</code> — the same toggle as the plugin card.</li>
<li>Or paste the patch below into <code>$DSH_HOME/profiles/&lt;profile&gt;/cordis.patch.yml</code> for the profile you start with <code>dsh --profile &lt;profile&gt;</code>.</li>
</ol>
<p>Changes apply when the profile is recomposed: at once with HMR, otherwise on the next <code>dsh</code> start. The plugin then shows up under <strong>Experimental plugins</strong>.</p>
<h3>2. Add the patch</h3>
<pre><code>${snippet}</code></pre>
<p><code>ownerStateFile</code> is where DSH keeps the relay address and the credential it receives. Replace <code>/home/&lt;user&gt;</code> with your home path: YAML does not expand <code>~</code>, so write <code>~/.dsh/liveshare/owner-shares.json</code> out in full. <code>allowedSubjectIds</code> stays empty — who may watch a share is decided on the relay, not in this file.</p>
<h3>3. Sign in and share</h3>
<ol>
<li>Open the Share dialog, enter ${relayAddress}, and press <strong>Sign in</strong>. DSH opens <code>/__liveshare/owner-login</code>; sign in with your relay login and password.</li>
<li>Go back to the dialog: the confirmed identity is there — create a share and send its link to viewers.</li>
</ol>
<p>Notes:</p>
<ul>
<li>The relay address is not part of the config: there is no <code>relayUrl</code> field — DSH stores the address in <code>ownerStateFile</code> when you enter it in the Share dialog.</li>
<li>If your profile still has <code>ownerIdentityProvider: keycloak</code>, replace it: this relay issues credentials as <code>${RELAY_IDENTITY_PROVIDER}</code>.</li>
<li>Owner, viewer and relay protocol versions must match.</li>
<li>Changing the relay address while signing in cancels the sign-in (DSH behaviour).</li>
<li>The display name on a share comes from the relay credential (your account display name); the local config cannot override it.</li>
</ul>
</section>`;
}
