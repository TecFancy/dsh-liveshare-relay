/**
 * Локальный провайдер: пароль + scrypt.
 *
 * Поведение не меняется относительно прежней прямой проверки в обработчиках:
 * неизвестный пользователь и отключённый пользователь тоже прогоняют scrypt по
 * фиктивному хешу, чтобы по времени ответа нельзя было перечислять пользователей.
 */

import {
  verifyPassword,
  DUMMY_PASSWORD_HASH,
  type UserDirectory,
} from "../users.js";
import type { AuthProvider, AuthRequest, AuthResult } from "./types.js";

/** Провайдер аутентификации по локальному паролю. */
export class LocalPasswordProvider implements AuthProvider {
  readonly id = "local-password";
  readonly interactive = false;

  constructor(private readonly users: UserDirectory) {}

  async authenticate(request: AuthRequest): Promise<AuthResult> {
    const user = this.users.find(request.userId);
    // Нет пользователя / отключён / нет локального пароля: всегда один scrypt,
    // чтобы выровнять время ответа и не раскрывать причину отказа.
    if (
      user === undefined ||
      user.disabled ||
      user.passwordHash === undefined
    ) {
      await verifyPassword(request.secret, DUMMY_PASSWORD_HASH);
      return {
        ok: false,
        reason:
          user !== undefined && user.disabled
            ? "user-disabled"
            : "invalid-credentials",
      };
    }
    const ok = await verifyPassword(request.secret, user.passwordHash);
    if (!ok) return { ok: false, reason: "invalid-credentials" };
    return {
      ok: true,
      userId: user.userId,
      subjectId: user.subjectId,
      displayName: user.displayName,
      providerId: this.id,
    };
  }
}
