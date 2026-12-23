/**
 * Сборка реестра провайдеров из конфигурации.
 *
 * `local-password` всегда доступен; будущие провайдеры добавляются в реестр только
 * если их id перечислен в `RELAY_AUTH_PROVIDERS`. Заглушки зарегистрированы, чтобы
 * контракт и точки расширения были видны уже сейчас.
 */

import type { UserDirectory } from "../users.js";
import { LocalPasswordProvider } from "./local-password.js";
import { MagicLinkProvider } from "./magic-link.js";
import { MtlsProvider } from "./mtls.js";
import { OidcProvider } from "./oidc.js";
import { AuthRegistry } from "./registry.js";
import type { AuthProvider } from "./types.js";
import { WebAuthnProvider } from "./webauthn.js";

/** Id провайдера по умолчанию. */
export const DEFAULT_PROVIDER_ID = "local-password";

/** Заглушки будущих провайдеров. */
const FUTURE_PROVIDERS: readonly AuthProvider[] = [
  new OidcProvider(),
  new WebAuthnProvider(),
  new MagicLinkProvider(),
  new MtlsProvider(),
];

/**
 * Построить реестр провайдеров.
 * @param users - пользовательский каталог для локального провайдера.
 * @param enabled - id включённых будущих провайдеров.
 * @returns реестр с `local-password` и включёнными заглушками.
 */
export function buildAuthRegistry(
  users: UserDirectory,
  enabled: readonly string[],
): AuthRegistry {
  const providers: AuthProvider[] = [new LocalPasswordProvider(users)];
  for (const provider of FUTURE_PROVIDERS) {
    if (enabled.includes(provider.id)) providers.push(provider);
  }
  return new AuthRegistry(providers);
}
