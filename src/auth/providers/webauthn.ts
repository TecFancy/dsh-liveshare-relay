/**
 * Заглушка провайдера WebAuthn / Passkeys.
 *
 * Будущая реализация: регистрация и проверка credential, привязка к `subjectId`.
 * Пока не реализовано — провайдер сообщает о недоступности.
 */

import type { AuthProvider, AuthRequest, AuthResult } from "./types.js";

/** Зарезервированный id провайдера WebAuthn. */
export const WEBAUTHN_PROVIDER_ID = "webauthn";

/** Заглушка: всегда `provider-unavailable`. */
export class WebAuthnProvider implements AuthProvider {
  readonly id = WEBAUTHN_PROVIDER_ID;
  readonly interactive = true;

  async authenticate(_request: AuthRequest): Promise<AuthResult> {
    return { ok: false, reason: "provider-unavailable" };
  }
}
