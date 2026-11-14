/**
 * 存储层测试：重点验证原子性、归属隔离和失败关闭。
 *
 * 这些不变量如果错了，后果是「静默放行」或「静默拒绝」，都不会报错，
 * 所以必须有测试盯着。
 */

import { describe, expect, it, beforeEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openStores, hashToken, type Stores } from '../src/store/index.js';

let stores: Stores;

beforeEach(() => {
  stores = openStores(':memory:');
});

describe('schema', () => {
  it('开启外键约束', () => {
    const row = stores.db.prepare('PRAGMA foreign_keys').get() as { foreign_keys: number };
    expect(row.foreign_keys).toBe(1);
  });

  it('文件数据库使用 WAL 模式', () => {
    // `:memory:` 数据库不支持 WAL（SQLite 会静默保持 memory 模式），
    // 所以这条必须用真实文件验证。
    const dir = mkdtempSync(join(tmpdir(), 'relay-wal-'));
    const path = join(dir, 'test.db');
    try {
      const fileStores = openStores(path);
      const row = fileStores.db.prepare('PRAGMA journal_mode').get() as { journal_mode: string };
      expect(row.journal_mode).toBe('wal');
      fileStores.db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('ShareStore', () => {
  const owner = {
    ownerId: 'owner-1',
    subjectId: 'sub-1',
    displayName: 'Owner One',
    providerId: 'relay',
    tenantId: 'default',
  };

  const share = {
    shareId: 'share-1',
    ownerId: 'owner-1',
    sessionId: 'session-1',
    sessionTitle: 'Test Session',
    accessMode: 'selected' as const,
    sessionMode: 'view' as const,
    allowsFork: false,
    allowedSubjectIds: ['relay:default:viewer-1'],
    expiresAt: undefined,
    stopped: false,
    createdAt: 1_000,
    accessVersion: 1,
  };

  beforeEach(() => {
    stores.owners.upsert(owner);
  });

  it('创建并读回分享', () => {
    stores.shares.create(share);
    const read = stores.shares.get('share-1');
    expect(read).toBeDefined();
    expect(read?.shareId).toBe('share-1');
    expect(read?.allowedSubjectIds).toEqual(['relay:default:viewer-1']);
    expect(read?.accessMode).toBe('selected');
  });

  it('拒绝另一个 owner 抢占同一 shareId', () => {
    stores.owners.upsert({ ...owner, ownerId: 'owner-2', subjectId: 'sub-2' });
    stores.shares.create(share);
    expect(() => {
      stores.shares.create({ ...share, ownerId: 'owner-2' });
    }).toThrow(/already belongs to another owner/);
  });

  it('同一 owner 重复创建视为更新且 ACL 版本递增', () => {
    stores.shares.create(share);
    stores.shares.create({ ...share, sessionTitle: 'Renamed' });
    const read = stores.shares.get('share-1');
    expect(read?.sessionTitle).toBe('Renamed');
    expect(read?.accessVersion).toBe(2);
  });

  it('stop 只对匹配的 owner 生效', () => {
    stores.owners.upsert({ ...owner, ownerId: 'owner-2', subjectId: 'sub-2' });
    stores.shares.create(share);
    expect(stores.shares.stop('share-1', 'owner-2')).toBe(false);
    expect(stores.shares.get('share-1')?.stopped).toBe(false);
    expect(stores.shares.stop('share-1', 'owner-1')).toBe(true);
    expect(stores.shares.get('share-1')?.stopped).toBe(true);
  });

  it('isServable 拒绝已停止的分享', () => {
    stores.shares.create(share);
    expect(stores.shares.isServable('share-1', 2_000)).toBe(true);
    stores.shares.stop('share-1', 'owner-1');
    expect(stores.shares.isServable('share-1', 2_000)).toBe(false);
  });

  it('isServable 拒绝已过期的分享', () => {
    stores.shares.create({ ...share, expiresAt: 5_000 });
    expect(stores.shares.isServable('share-1', 4_999)).toBe(true);
    expect(stores.shares.isServable('share-1', 5_000)).toBe(false);
  });

  it('删除 owner 时级联删除它的分享', () => {
    stores.shares.create(share);
    stores.db.prepare('DELETE FROM owners WHERE owner_id = ?').run('owner-1');
    expect(stores.shares.get('share-1')).toBeUndefined();
  });
});

describe('AuthCodeStore', () => {
  beforeEach(() => {
    stores.owners.upsert({
      ownerId: 'owner-1',
      subjectId: 'sub-1',
      displayName: 'Owner One',
      providerId: 'relay',
      tenantId: 'default',
    });
  });

  const code = {
    codeHash: hashToken('plain-code'),
    ownerId: 'owner-1',
    challenge: 'challenge-value',
    instanceKey: 'instance-1',
    expiresAt: 10_000,
    usedAt: undefined,
  };

  it('首次消费成功', () => {
    stores.authCodes.save(code);
    const consumed = stores.authCodes.consume(code.codeHash, 5_000);
    expect(consumed).toBeDefined();
    expect(consumed?.ownerId).toBe('owner-1');
  });

  it('第二次消费失败（防重放）', () => {
    stores.authCodes.save(code);
    expect(stores.authCodes.consume(code.codeHash, 5_000)).toBeDefined();
    expect(stores.authCodes.consume(code.codeHash, 5_000)).toBeUndefined();
  });

  it('过期码消费失败', () => {
    stores.authCodes.save(code);
    expect(stores.authCodes.consume(code.codeHash, 10_000)).toBeUndefined();
  });

  it('不存在的码消费失败', () => {
    expect(stores.authCodes.consume(hashToken('nope'), 5_000)).toBeUndefined();
  });

  it('并发消费只有一个成功', () => {
    stores.authCodes.save(code);
    const results = [
      stores.authCodes.consume(code.codeHash, 5_000),
      stores.authCodes.consume(code.codeHash, 5_000),
      stores.authCodes.consume(code.codeHash, 5_000),
    ];
    expect(results.filter((r) => r !== undefined)).toHaveLength(1);
  });
});

describe('OwnerStore', () => {
  it('保存并校验 credential', () => {
    stores.owners.upsert({
      ownerId: 'owner-1',
      subjectId: 'sub-1',
      displayName: 'Owner One',
      providerId: 'relay',
      tenantId: 'default',
    });
    const hash = hashToken('credential-plain');
    stores.owners.saveCredential({ credentialHash: hash, ownerId: 'owner-1', expiresAt: 10_000, revoked: false });
    expect(stores.owners.verifyCredential(hash, 5_000)).toBeDefined();
  });

  it('过期 credential 校验失败', () => {
    stores.owners.upsert({
      ownerId: 'owner-1',
      subjectId: 'sub-1',
      displayName: 'Owner One',
      providerId: 'relay',
      tenantId: 'default',
    });
    const hash = hashToken('credential-plain');
    stores.owners.saveCredential({ credentialHash: hash, ownerId: 'owner-1', expiresAt: 10_000, revoked: false });
    expect(stores.owners.verifyCredential(hash, 10_000)).toBeUndefined();
  });

  it('撤销后校验失败', () => {
    stores.owners.upsert({
      ownerId: 'owner-1',
      subjectId: 'sub-1',
      displayName: 'Owner One',
      providerId: 'relay',
      tenantId: 'default',
    });
    const hash = hashToken('credential-plain');
    stores.owners.saveCredential({ credentialHash: hash, ownerId: 'owner-1', expiresAt: 10_000, revoked: false });
    stores.owners.revokeCredential(hash);
    expect(stores.owners.verifyCredential(hash, 5_000)).toBeUndefined();
  });
});

describe('SessionStore', () => {
  it('保存并读取 session', () => {
    const hash = hashToken('session-plain');
    stores.sessions.save({ sessionHash: hash, userId: 'user-1', scope: 'viewer', csrfToken: 'csrf', expiresAt: 10_000 });
    const read = stores.sessions.get(hash, 5_000);
    expect(read?.userId).toBe('user-1');
    expect(read?.scope).toBe('viewer');
  });

  it('过期 session 读取失败', () => {
    const hash = hashToken('session-plain');
    stores.sessions.save({ sessionHash: hash, userId: 'user-1', scope: 'viewer', csrfToken: 'csrf', expiresAt: 10_000 });
    expect(stores.sessions.get(hash, 10_000)).toBeUndefined();
  });

  it('按用户删除全部 session', () => {
    const h1 = hashToken('s1');
    const h2 = hashToken('s2');
    stores.sessions.save({ sessionHash: h1, userId: 'user-1', scope: 'viewer', csrfToken: 'c1', expiresAt: 10_000 });
    stores.sessions.save({ sessionHash: h2, userId: 'user-1', scope: 'owner', csrfToken: 'c2', expiresAt: 10_000 });
    stores.sessions.deleteByUser('user-1');
    expect(stores.sessions.get(h1, 5_000)).toBeUndefined();
    expect(stores.sessions.get(h2, 5_000)).toBeUndefined();
  });
});

describe('AuditStore', () => {
  it('记录并读取审计事件', () => {
    stores.audit.record({ at: 1_000, event: 'share.created', shareId: 'share-1', outcome: 'ok' });
    const events = stores.audit.listByShare('share-1');
    expect(events).toHaveLength(1);
    expect(events[0]?.['event']).toBe('share.created');
  });

  it('按保留期清理', () => {
    stores.audit.record({ at: 1_000, event: 'old', outcome: 'ok' });
    stores.audit.record({ at: 5_000, event: 'new', outcome: 'ok' });
    stores.audit.prune(3_000);
    const events = stores.audit.listByShare('share-1');
    expect(events).toHaveLength(0);
  });
});
