/**
 * Заглушка провайдера mTLS.
 *
 * Будущая реализация: проверка клиентского сертификата для машинных зрителей
 * или доверенной сети. Пока не реализовано — провайдер сообщает о недоступности.
 */

import type { AuthProvider, AuthRequest, AuthResult } from "./types.js";

/** Зарезервированный id провайдера mTLS. */
export const MTLS_PROVIDER_ID = "mtls";

/** Заглушка: всегда `provider-unavailable`. */
export class MtlsProvider implements AuthProvider {
  readonly id = MTLS_PROVIDER_ID;
  readonly interactive = false;

  async authenticate(_request: AuthRequest): Promise<AuthResult> {
    return { ok: false, reason: "provider-unavailable" };
  }
}
