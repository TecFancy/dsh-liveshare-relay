/**
 * credential 测试：格式兼容性、签名、过期、撤销。
 *
 * 最关键的一条：我们签发的 credential 必须能被 **owner 侧的真实解析逻辑** 读出。
 * 这里直接复刻 owner 的 `decodeOwnerCredential` 实现来验证，而不是自己写一个
 * 「看起来对」的断言——否则格式错了测试也会过。
 */

import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import {
  issueCredential,
  decodeCredential,
  verifyCredentialSignature,
  verifyCredential,
  type CredentialPayload,
} from '../src/auth/credential.js';

const secret = randomBytes(32);

/**
 * 复刻 owner 侧 `owner-credential-file.ts:74-107` 的 `decodeOwnerCredential`。
 *
 * 这段代码逐行照抄官方实现，用来验证我们的 credential 格式真的兼容。
 * 如果官方改了格式，这个测试会失败——这正是我们想要的。
 */
function ownerDecodeOwnerCredential(credential: string): {
  expiresAt?: string;
  displayName?: string;
  subjectId?: string;
  avatarUrl?: string;
} | undefined {
  const dot = credential.lastIndexOf('.');
  if (dot <= 0) return undefined;
  let payload: unknown;
  try {
    payload = JSON.parse(Buffer.from(credential.slice(0, dot), 'base64url').toString('utf8')) as unknown;
  } catch {
    return undefined;
  }
  if (typeof payload !== 'object' || payload === null) return undefined;
  const value = payload as Record<string, unknown>;
  const expiresAt =
    typeof value['expiresAt'] === 'number' && Number.isFinite(value['expiresAt'])
      ? new Date(value['expiresAt']).toISOString()
      : undefined;
  return {
    ...(expiresAt === undefined ? {} : { expiresAt }),
    ...(typeof value['displayName'] === 'string' && value['displayName'] !== ''
      ? { displayName: value['displayName'] }
      : {}),
    ...(typeof value['subjectId'] === 'string' && value['subjectId'] !== ''
      ? { subjectId: value['subjectId'] }
      : {}),
    ...(typeof value['avatarUrl'] === 'string' && value['avatarUrl'] !== ''
      ? { avatarUrl: value['avatarUrl'] }
      : {}),
  };
}

const payload: CredentialPayload = {
  expiresAt: 1_760_000_000_000,
  subjectId: 'owner-subject',
  displayName: 'Owner Name',
};

describe('owner 侧兼容性（最关键）', () => {
  it('我们签发的 credential 能被 owner 的解析逻辑读出', () => {
    const credential = issueCredential({ payload, secret });
    const decoded = ownerDecodeOwnerCredential(credential);
    expect(decoded).toBeDefined();
    expect(decoded?.subjectId).toBe('owner-subject');
    expect(decoded?.displayName).toBe('Owner Name');
    // owner 把数字毫秒转成 ISO 展示
    expect(decoded?.expiresAt).toBe(new Date(1_760_000_000_000).toISOString());
  });

  it('owner 能读出 avatarUrl', () => {
    const credential = issueCredential({
      payload: { ...payload, avatarUrl: 'https://example.com/a.png' },
      secret,
    });
    expect(ownerDecodeOwnerCredential(credential)?.avatarUrl).toBe('https://example.com/a.png');
  });

  it('opaque token 会被 owner 解析失败（证明为什么不能用 opaque）', () => {
    // 一个没有点的随机串，模拟第三方那种 opaque token
    const opaque = randomBytes(32).toString('base64url');
    expect(ownerDecodeOwnerCredential(opaque)).toBeUndefined();
  });

  it('expiresAt 是字符串时 owner 读不出过期时间（证明必须是数字）', () => {
    // 手工构造一个 expiresAt 为 ISO 字符串的 payload
    const body = Buffer.from(
      JSON.stringify({ expiresAt: '2026-01-01T00:00:00.000Z', subjectId: 'x' }),
      'utf8',
    ).toString('base64url');
    const credential = `${body}.fakesig`;
    const decoded = ownerDecodeOwnerCredential(credential);
    expect(decoded).toBeDefined();
    // owner 只认 number，字符串被忽略
    expect(decoded?.expiresAt).toBeUndefined();
  });
});

describe('签发与解析', () => {
  it('签发后能解析回原 payload', () => {
    const credential = issueCredential({ payload, secret });
    const decoded = decodeCredential(credential);
    expect(decoded?.expiresAt).toBe(payload.expiresAt);
    expect(decoded?.subjectId).toBe(payload.subjectId);
    expect(decoded?.displayName).toBe(payload.displayName);
  });

  it('按最后一个点分割（payload 里含点也不影响）', () => {
    const credential = issueCredential({ payload, secret });
    // 签名部分不含点，payload 是 base64url 也不含点，所以只有一个点
    expect(credential.split('.').length).toBe(2);
  });

  it('解析非法输入返回 undefined', () => {
    expect(decodeCredential('')).toBeUndefined();
    expect(decodeCredential('nodot')).toBeUndefined();
    expect(decodeCredential('.sig')).toBeUndefined();
    expect(decodeCredential('notbase64!!!.sig')).toBeUndefined();
  });

  it('payload 缺 expiresAt 时解析失败', () => {
    const body = Buffer.from(JSON.stringify({ subjectId: 'x' }), 'utf8').toString('base64url');
    expect(decodeCredential(`${body}.sig`)).toBeUndefined();
  });

  it('payload 缺 subjectId 时解析失败', () => {
    const body = Buffer.from(JSON.stringify({ expiresAt: 1 }), 'utf8').toString('base64url');
    expect(decodeCredential(`${body}.sig`)).toBeUndefined();
  });
});

describe('签名校验', () => {
  it('正确签名通过', () => {
    const credential = issueCredential({ payload, secret });
    expect(verifyCredentialSignature(credential, secret)).toBe(true);
  });

  it('错误密钥失败', () => {
    const credential = issueCredential({ payload, secret });
    expect(verifyCredentialSignature(credential, randomBytes(32))).toBe(false);
  });

  it('篡改 payload 失败', () => {
    const credential = issueCredential({ payload, secret });
    const dot = credential.lastIndexOf('.');
    const tamperedBody = Buffer.from(
      JSON.stringify({ ...payload, subjectId: 'attacker' }),
      'utf8',
    ).toString('base64url');
    expect(verifyCredentialSignature(`${tamperedBody}${credential.slice(dot)}`, secret)).toBe(false);
  });

  it('篡改签名失败', () => {
    const credential = issueCredential({ payload, secret });
    const dot = credential.lastIndexOf('.');
    expect(verifyCredentialSignature(`${credential.slice(0, dot)}.AAAA`, secret)).toBe(false);
  });

  it('空签名失败', () => {
    const credential = issueCredential({ payload, secret });
    const dot = credential.lastIndexOf('.');
    expect(verifyCredentialSignature(`${credential.slice(0, dot)}.`, secret)).toBe(false);
  });
});

describe('完整校验', () => {
  it('有效 credential 通过', () => {
    const credential = issueCredential({ payload, secret });
    expect(verifyCredential(credential, secret, 1_700_000_000_000)).toBeDefined();
  });

  it('过期 credential 失败', () => {
    const credential = issueCredential({ payload, secret });
    expect(verifyCredential(credential, secret, 1_760_000_000_000)).toBeUndefined();
  });

  it('签名无效时即使未过期也失败', () => {
    const credential = issueCredential({ payload, secret });
    expect(verifyCredential(credential, randomBytes(32), 1_700_000_000_000)).toBeUndefined();
  });
});

describe('完整认证（三轨合一）', () => {
  it('有效 credential 通过', async () => {
    const { authenticateCredential } = await import('../src/auth/credential.js');
    const { openStores, hashToken } = await import('../src/store/index.js');
    const stores = openStores(':memory:');
    stores.owners.upsert({
      ownerId: 'o1',
      subjectId: 's1',
      displayName: 'O',
      providerId: 'relay',
      tenantId: 'default',
    });
    const credential = issueCredential({ payload, secret });
    stores.owners.saveCredential({
      credentialHash: hashToken(credential),
      ownerId: 'o1',
      expiresAt: payload.expiresAt,
      revoked: false,
    });
    const result = authenticateCredential(credential, secret, stores.owners, hashToken, 1_700_000_000_000);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.ownerId).toBe('o1');
  });

  it('撤销后完整认证失败（这是 verifyCredential 单独做不到的）', async () => {
    const { authenticateCredential } = await import('../src/auth/credential.js');
    const { openStores, hashToken } = await import('../src/store/index.js');
    const stores = openStores(':memory:');
    stores.owners.upsert({
      ownerId: 'o1',
      subjectId: 's1',
      displayName: 'O',
      providerId: 'relay',
      tenantId: 'default',
    });
    const credential = issueCredential({ payload, secret });
    stores.owners.saveCredential({
      credentialHash: hashToken(credential),
      ownerId: 'o1',
      expiresAt: payload.expiresAt,
      revoked: false,
    });
    stores.owners.revokeCredential(hashToken(credential));

    // 密码学校验仍然通过——这正是为什么不能单独用它
    expect(verifyCredential(credential, secret, 1_700_000_000_000)).toBeDefined();
    // 完整认证必须失败
    const result = authenticateCredential(credential, secret, stores.owners, hashToken, 1_700_000_000_000);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toBe('revoked');
  });

  it('签名无效时完整认证失败', async () => {
    const { authenticateCredential } = await import('../src/auth/credential.js');
    const { openStores, hashToken } = await import('../src/store/index.js');
    const stores = openStores(':memory:');
    const credential = issueCredential({ payload, secret });
    const result = authenticateCredential(credential, randomBytes(32), stores.owners, hashToken, 1_700_000_000_000);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toBe('invalid-signature');
  });

  it('过期时完整认证失败', async () => {
    const { authenticateCredential } = await import('../src/auth/credential.js');
    const { openStores, hashToken } = await import('../src/store/index.js');
    const stores = openStores(':memory:');
    const credential = issueCredential({ payload, secret });
    const result = authenticateCredential(credential, secret, stores.owners, hashToken, 1_760_000_000_000);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toBe('expired');
  });
});
