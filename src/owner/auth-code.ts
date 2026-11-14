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
  /** 明文授权码，只返回一次。 */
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

/** owner 授权服务。 */
export class OwnerAuthService {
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
    this.authCodes.prune(now);
  }
}
