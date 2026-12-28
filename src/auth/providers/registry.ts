/**
 * Реестр провайдеров аутентификации.
 *
 * Обработчики входа выбирают провайдера по id, а не вызывают конкретную функцию.
 * Порядок провайдеров задаётся конфигом `RELAY_AUTH_PROVIDERS`.
 */

import type { AuthProvider, AuthRequest, AuthResult } from "./types.js";

/** Реестр провайдеров. */
export class AuthRegistry {
  private readonly byId = new Map<string, AuthProvider>();

  constructor(providers: readonly AuthProvider[]) {
    for (const provider of providers) this.byId.set(provider.id, provider);
  }

  /** Есть ли провайдер с таким id. */
  has(id: string): boolean {
    return this.byId.has(id);
  }

  /** Список id зарегистрированных провайдеров. */
  ids(): string[] {
    return [...this.byId.keys()];
  }

  /**
   * Аутентифицировать через конкретный провайдер.
   * @param id - id провайдера.
   * @param request - запрос.
   * @returns результат; `provider-unavailable`, если провайдер не зарегистрирован.
   */
  async authenticate(id: string, request: AuthRequest): Promise<AuthResult> {
    const provider = this.byId.get(id);
    if (provider === undefined)
      return { ok: false, reason: "provider-unavailable" };
    return provider.authenticate(request);
  }

  /**
   * Попробовать неинтерактивные провайдеры в заданном порядке до первого успеха.
   * @param request - запрос.
   * @param order - порядок id (обычно из конфига).
   * @returns результат первого успешного провайдера либо `invalid-credentials`.
   */
  async authenticateAny(
    request: AuthRequest,
    order: readonly string[],
  ): Promise<AuthResult> {
    for (const id of order) {
      const provider = this.byId.get(id);
      if (provider === undefined || provider.interactive) continue;
      const result = await provider.authenticate(request);
      if (result.ok) return result;
    }
    return { ok: false, reason: "invalid-credentials" };
  }
}
