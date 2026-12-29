/**
 * Приглашения на регистрацию: TTL-хелперы и вычисление статуса.
 *
 * Статус приглашения не хранится, а выводится из фактов (`used_at`, `revoked_at`,
 * `expires_at`) — так он не может разойтись с данными. TTL ограничен снизу часом
 * и сверху 365 сутками: бессрочных приглашений нет.
 */

import type { InviteRecord } from "../store/index.js";

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

/** Минимальный TTL приглашения — 1 час. */
export const MIN_INVITE_TTL_MS = HOUR_MS;

/** TTL приглашения по умолчанию — 7 суток. */
export const DEFAULT_INVITE_TTL_MS = 7 * DAY_MS;

/** Максимальный TTL приглашения — 365 суток. */
export const MAX_INVITE_TTL_MS = 365 * DAY_MS;

/**
 * Разобрать длительность вида `30m`, `12h`, `7d` (CLI `--ttl`).
 *
 * Диапазон здесь не проверяется — это делает сервис (`invalid-ttl`), чтобы CLI и
 * JSON-API отвечали одинаково.
 * @param input - строка длительности.
 * @returns миллисекунды или undefined, если формат не распознан.
 */
export function parseDuration(input: string): number | undefined {
  const match = /^(\d+)([mhd])$/u.exec(input.trim());
  if (match === null) return undefined;
  const amount = Number(match[1]);
  const unit = match[2];
  if (!Number.isSafeInteger(amount) || amount <= 0) return undefined;
  const factor = unit === "m" ? MINUTE_MS : unit === "h" ? HOUR_MS : DAY_MS;
  const value = amount * factor;
  return Number.isSafeInteger(value) ? value : undefined;
}

/**
 * Записать длительность в самом крупном целом виде: `7d`, `12h`, `30m`.
 * @param ms - длительность в миллисекундах.
 * @returns человекочитаемая строка.
 */
export function formatDuration(ms: number): string {
  if (ms % DAY_MS === 0) return `${String(ms / DAY_MS)}d`;
  if (ms % HOUR_MS === 0) return `${String(ms / HOUR_MS)}h`;
  if (ms % MINUTE_MS === 0) return `${String(ms / MINUTE_MS)}m`;
  return `${String(ms)}ms`;
}

/** Статус приглашения. */
export type InviteStatus = "pending" | "used" | "revoked" | "expired";

/**
 * Вывести статус приглашения.
 * @param invite - запись приглашения.
 * @param now - текущее время.
 * @returns `used` (использовано), `revoked` (отозвано), `expired` (истекло) или
 *   `pending` (ещё действительно).
 */
export function inviteStatusOf(invite: InviteRecord, now: number): InviteStatus {
  if (invite.usedAt !== undefined) return "used";
  if (invite.revokedAt !== undefined) return "revoked";
  if (invite.expiresAt <= now) return "expired";
  return "pending";
}
