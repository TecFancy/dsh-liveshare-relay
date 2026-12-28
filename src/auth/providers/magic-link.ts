/**
 * Заглушка провайдера magic-link / одноразовых кодов.
 *
 * Будущая реализация: короткоживущий одноразовый код, привязанный к
 * PKCE-верификатору и instance/origin, доставка через SMTP или иной канал.
 * Пока не реализовано — провайдер сообщает о недоступности.
 */

import type { AuthProvider, AuthRequest, AuthResult } from "./types.js";

/** Зарезервированный id провайдера magic-link. */
export const MAGIC_LINK_PROVIDER_ID = "magic-link";

/** Заглушка: всегда `provider-unavailable`. */
export class MagicLinkProvider implements AuthProvider {
  readonly id = MAGIC_LINK_PROVIDER_ID;
  readonly interactive = true;

  async authenticate(_request: AuthRequest): Promise<AuthResult> {
    return { ok: false, reason: "provider-unavailable" };
  }
}
