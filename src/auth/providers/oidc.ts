/**
 * Заглушка провайдера OIDC (Keycloak).
 *
 * Будущая реализация: Authorization Code + PKCE, валидация `id_token`
 * (issuer, audience, nonce, подпись через JWKS), маппинг `sub` → `subjectId`,
 * проверка realm/tenant. Пока не реализовано — провайдер сообщает о недоступности.
 *
 * Контракт (интерфейс `AuthProvider`) уже зафиксирован, поэтому подключение
 * реальной реализации не потребует правок обработчиков входа.
 */

import type { AuthProvider, AuthRequest, AuthResult } from "./types.js";

/** Зарезервированный id провайдера OIDC. */
export const OIDC_PROVIDER_ID = "oidc";

/** Заглушка: всегда `provider-unavailable`. */
export class OidcProvider implements AuthProvider {
  readonly id = OIDC_PROVIDER_ID;
  readonly interactive = true;

  async authenticate(_request: AuthRequest): Promise<AuthResult> {
    return { ok: false, reason: "provider-unavailable" };
  }
}
