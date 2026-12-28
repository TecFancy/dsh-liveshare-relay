/**
 * owner 授权码：签发、兑换。
 *
 * 这是堵住第三方漏洞的核心。第三方的问题是 `/__liveshare/owner-authorize`
 * 无任何身份验证，任何人 POST 三个字段就能拿到 owner 凭据。
 *
 * 这里的设计：
 * 1. 授权码只能由**已登录的 owner session** 签发，身份从 session 取，不从表单取。
 * 2. 授权码绑定 ownerId、PKCE challenge、instanceKey，短过期（默认 60 秒）。
 * 3. 兑换时校验 PKCE（S256），原子消费，只能兑换一次。
 * 4. 兑换出的 credential 身份直接取授权码绑定值，不接受调用者自报。
 */

import { createHash } from 'node:crypto';
import { hashToken, type AuthCodeStore, type OwnerStore, type OwnerRecord } from '../store/index.js';
import { randomToken, toBase64Url, safeEqual } from '../shared/crypto.js';
import { issueCredential, type CredentialPayload } from '../auth/credential.js';

/** 授权码签发结果。 */
export interface IssuedAuthCode {
  /** 明文授权码，仅在内存中短暂保留。 */
  readonly code: string;
  /** 过期时间（毫秒时间戳）。 */
  readonly expiresAt: number;
}

/** 兑换结果。 */
export type RedeemResult =
  | { readonly ok: true; readonly credential: string; readonly owner: OwnerRecord }
  | { readonly ok: false; readonly error: 'invalid-code' | 'invalid-code-verifier' | 'code-replayed' | 'owner-not-found' };

/**
 * 计算 PKCE S256 challenge。
 * @param verifier - code verifier。
 * @returns base64url(SHA256(verifier))。
 */
export function pkceChallenge(verifier: string): string {
  return toBase64Url(createHash('sha256').update(verifier, 'utf8').digest());
}

interface PollRequest {
  state: string;
  instance: string;
  challenge: string;
  origin: string;
  ownerId: string;
}

interface PollAttempt {
  request: PollRequest;
  expiresAt: number;
  issued?: IssuedAuthCode;
  windowStart: number;
  polls: number;
}

function matches(a: PollRequest, b: PollRequest): boolean {
  return a.instance === b.instance && a.challenge === b.challenge &&
    a.origin === b.origin && a.ownerId === b.ownerId;
}

/** Сколько поллингов в секунду суммарно разрешено одному owner'у. */
const MAX_POLLS_PER_OWNER = 10;

/** Бюджет поллинга одного owner'а в текущем окне. */
interface OwnerPollBudget {
  windowStart: number;
  polls: number;
}

/** Глобальный потолок числа живых попыток (по всем owner'ам). */
const MAX_ATTEMPTS = 1024;

/**
 * Потолок попыток на одного owner'а.
 *
 * `state` выбирает клиент, поэтому без квоты один залогиненный аккаунт занимает
 * весь общий пул (1024 формы) и `beginPoll` начинает отказывать всем остальным.
 * 1024 / 64 = 16 owner'ов помещаются в общий потолок целиком.
 */
const MAX_ATTEMPTS_PER_OWNER = 64;

/** owner 授权服务。 */
export class OwnerAuthService {
  // Keep plaintext out of SQLite. Only an authenticated authorization page allocates a slot.
  private readonly attempts = new Map<string, PollAttempt>();
  /**
   * Суммарный бюджет поллинга на owner'а.
   *
   * Лимит на попытку (`attempt.polls`) не мешает плодить сами попытки: `beginPoll`
   * пускает до `MAX_ATTEMPTS_PER_OWNER` живых попыток на owner'а, и каждая поллит
   * независимо. Без бюджета на owner'а один клиент удесятеряет нагрузку и обходит
   * лимит, просто открыв больше форм.
   */
  private readonly ownerPolls = new Map<string, OwnerPollBudget>();

  beginPoll(request: PollRequest, now: number): boolean {
    const current = this.attempts.get(request.state);
    if (current && current.expiresAt > now) return matches(current.request, request);
    // Квота на owner'а до общей проверки: один аккаунт не выедает весь пул.
    if (this.liveAttemptsOf(request.ownerId, now) >= MAX_ATTEMPTS_PER_OWNER) return false;
    if (this.attempts.size >= MAX_ATTEMPTS) {
      this.pruneAttempts(now);
      if (this.attempts.size >= MAX_ATTEMPTS) return false;
    }
    this.attempts.set(request.state, { request, expiresAt: now + 5 * 60_000, windowStart: now, polls: 0 });
    return true;
  }

  /**
   * Сколько живых попыток у owner'а (просроченные не считаем).
   * @param ownerId - id owner'а из аутентифицированной сессии.
   * @param now - текущее время.
   * @returns число попыток, ещё не истёкших на `now`.
   */
  private liveAttemptsOf(ownerId: string, now: number): number {
    let count = 0;
    for (const attempt of this.attempts.values()) {
      if (attempt.request.ownerId === ownerId && attempt.expiresAt > now) count += 1;
    }
    return count;
  }

  approvePoll(request: PollRequest, now: number): boolean {
    const attempt = this.attempts.get(request.state);
    if (!attempt || attempt.expiresAt <= now || !matches(attempt.request, request)) return false;
    if (!attempt.issued) {
      attempt.issued = this.issueCode(request.ownerId, request.challenge, request.instance, now);
      attempt.expiresAt = attempt.issued.expiresAt;
      attempt.polls = 0;
    }
    return true;
  }

  poll(state: string, instance: string, now: number) {
    const attempt = this.attempts.get(state);
    if (!attempt || attempt.expiresAt <= now || attempt.request.instance !== instance) {
      return { status: 'expired' } as const;
    }
    // DSH polls once a second. Signal excessive retries with a transient HTTP error.
    if (now - attempt.windowStart >= 1000) {
      attempt.windowStart = now;
      attempt.polls = 0;
    }
    if (attempt.polls >= 10) return undefined;
    if (!this.takeOwnerPoll(attempt.request.ownerId, now)) return undefined;
    attempt.polls++;
    return attempt.issued
      ? { status: 'issued', code: attempt.issued.code } as const
      : { status: 'pending' } as const;
  }

  /**
   * Списать один поллинг из бюджета owner'а.
   * @param ownerId - id owner'а.
   * @param now - текущее время.
   * @returns true, если поллинг разрешён.
   */
  private takeOwnerPoll(ownerId: string, now: number): boolean {
    const budget = this.ownerPolls.get(ownerId);
    if (budget === undefined || now - budget.windowStart >= 1000) {
      if (this.ownerPolls.size >= 1024) this.pruneOwnerPolls(now);
      this.ownerPolls.set(ownerId, { windowStart: now, polls: 1 });
      return true;
    }
    if (budget.polls >= MAX_POLLS_PER_OWNER) return false;
    budget.polls += 1;
    return true;
  }

  private pruneAttempts(now: number): void {
    for (const [state, attempt] of this.attempts) {
      if (attempt.expiresAt <= now) this.attempts.delete(state);
    }
  }

  private pruneOwnerPolls(now: number): void {
    for (const [ownerId, budget] of this.ownerPolls) {
      if (now - budget.windowStart >= 1000) this.ownerPolls.delete(ownerId);
    }
  }

  constructor(
    private readonly authCodes: AuthCodeStore,
    private readonly owners: OwnerStore,
    private readonly signingSecret: Buffer,
    private readonly codeTtlMs: number,
    private readonly credentialTtlMs: number,
  ) {}

  /**
   * 签发一个授权码。
   *
   * **调用方必须先验证 owner 已登录**，并把 session 里的 ownerId 传进来。
   * 这个函数本身不做身份验证——它信任调用方已经做过了。
   * @param ownerId - 已认证的 owner id。
   * @param challenge - PKCE S256 challenge。
   * @param instanceKey - owner 实例标识。
   * @param now - 当前时间。
   * @returns 明文授权码。
   */
  issueCode(ownerId: string, challenge: string, instanceKey: string, now: number): IssuedAuthCode {
    const code = randomToken(32);
    const expiresAt = now + this.codeTtlMs;
    this.authCodes.save({
      codeHash: hashToken(code),
      ownerId,
      challenge,
      instanceKey,
      expiresAt,
      usedAt: undefined,
    });
    return { code, expiresAt };
  }

  /**
   * 用授权码兑换 owner credential。
   *
   * 顺序很重要：先原子消费授权码，再校验 PKCE。这样即使 PKCE 错了，
   * 授权码也已经被消费掉，攻击者无法重试——这是防暴力破解的关键。
   * @param code - 明文授权码。
   * @param verifier - PKCE code verifier。
   * @param now - 当前时间。
   * @returns 兑换结果。
   */
  redeem(code: string, verifier: string, instanceKey: string, now: number): RedeemResult {
    const consumed = this.authCodes.consume(hashToken(code), now);
    if (consumed.kind === 'replayed') {
      // owner 侧用 `code-replayed` 区分「重放」和「一般失败」，必须原样返回
      return { ok: false, error: 'code-replayed' };
    }
    if (consumed.kind === 'invalid') {
      return { ok: false, error: 'invalid-code' };
    }
    // Consumption also spends the code on a failed verifier or instance check.
    for (const [state, attempt] of this.attempts) {
      if (attempt.issued?.code === code) {
        this.attempts.delete(state);
        break;
      }
    }
    const record = consumed.record;

    // PKCE 校验：S256 only
    const expected = pkceChallenge(verifier);
    if (!safeEqual(expected, record.challenge)) {
      return { ok: false, error: 'invalid-code-verifier' };
    }

    // instanceKey 校验：授权码绑定的是哪个 owner 实例，兑换时必须一致。
    // 不校验的话，一个实例的授权码能被另一个实例兑换。
    if (!safeEqual(record.instanceKey, instanceKey)) {
      return { ok: false, error: 'invalid-code-verifier' };
    }

    const owner = this.owners.get(record.ownerId);
    if (owner === undefined) {
      return { ok: false, error: 'owner-not-found' };
    }

    const payload: CredentialPayload = {
      expiresAt: now + this.credentialTtlMs,
      subjectId: owner.subjectId,
      displayName: owner.displayName,
    };
    const credential = issueCredential({ payload, secret: this.signingSecret });

    // 保存 credential 哈希用于撤销
    this.owners.saveCredential({
      credentialHash: hashToken(credential),
      ownerId: owner.ownerId,
      expiresAt: payload.expiresAt,
      revoked: false,
    });

    return { ok: true, credential, owner };
  }

  /** 清理过期授权码。 */
  prune(now: number): void {
    this.pruneAttempts(now);
    this.pruneOwnerPolls(now);
    this.authCodes.prune(now);
  }
}
