/**
 * Контракт провайдеров аутентификации.
 *
 * Текущий способ (пароль + scrypt) вынесен в `LocalPasswordProvider`. Будущие
 * способы (OIDC/Keycloak, WebAuthn, magic-link, mTLS) реализуют тот же интерфейс,
 * поэтому обработчики входа не зависят от конкретного механизма.
 */

/** Запрос на аутентификацию. */
export interface AuthRequest {
  /** Идентификатор пользователя (логин). */
  readonly userId: string;
  /** Секрет: пароль, одноразовый код или assertion. */
  readonly secret: string;
  /** IP клиента (для аудита). */
  readonly ip: string;
  /** Текущее время (мс). */
  readonly now: number;
}

/** Причина отказа. */
export type AuthFailureReason =
  | "invalid-credentials"
  | "user-disabled"
  | "provider-unavailable";

/** Результат аутентификации. */
export type AuthResult =
  | {
      readonly ok: true;
      readonly userId: string;
      readonly subjectId: string;
      readonly displayName: string;
      readonly providerId: string;
    }
  | { readonly ok: false; readonly reason: AuthFailureReason };

/** Провайдер аутентификации. */
export interface AuthProvider {
  /** Стабильный идентификатор провайдера, например `local-password`. */
  readonly id: string;
  /** Требует ли интерактивного редиректа (OIDC/WebAuthn) вместо формы. */
  readonly interactive: boolean;
  /** Аутентифицировать запрос. */
  authenticate(request: AuthRequest): Promise<AuthResult>;
}
