/**
 * 用户目录测试：YAML 解析、密码校验、失败关闭。
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadUsers, hashPassword, verifyPassword, UserDirectory, UsersFileError } from '../src/auth/users.js';

function withUsersFile(content: string, fn: (path: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'relay-users-'));
  const path = join(dir, 'users.yaml');
  try {
    writeFileSync(path, content, 'utf8');
    fn(path);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('loadUsers', () => {
  it('解析一个 owner 和一个 viewer', () => {
    withUsersFile(
      `users:
  alice:
    subjectId: alice-sub
    displayName: Alice
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - owner
  bob:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
`,
      (path) => {
        const users = loadUsers(path);
        expect(users).toHaveLength(2);
        expect(users[0]?.userId).toBe('alice');
        expect(users[0]?.subjectId).toBe('alice-sub');
        expect(users[0]?.roles).toEqual(['owner']);
        expect(users[1]?.userId).toBe('bob');
        // subjectId 缺省时回退到 userId
        expect(users[1]?.subjectId).toBe('bob');
      },
    );
  });

  it('忽略注释和空行', () => {
    withUsersFile(
      `# 这是注释
users:
  # 另一个注释

  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
`,
      (path) => {
        expect(loadUsers(path)).toHaveLength(1);
      },
    );
  });

  it('拒绝没有密码的用户', () => {
    withUsersFile(
      `users:
  alice:
    roles:
      - viewer
`,
      (path) => {
        expect(() => loadUsers(path)).toThrow(UsersFileError);
      },
    );
  });

  it('拒绝没有有效角色的用户', () => {
    withUsersFile(
      `users:
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - admin
`,
      (path) => {
        expect(() => loadUsers(path)).toThrow(/no valid role/);
      },
    );
  });

  it('拒绝重复用户 id', () => {
    withUsersFile(
      `users:
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
`,
      (path) => {
        expect(() => loadUsers(path)).toThrow(/duplicate user id/);
      },
    );
  });

  it('拒绝空用户列表', () => {
    withUsersFile('users:\n', (path) => {
      expect(() => loadUsers(path)).toThrow(/defines no users/);
    });
  });

  it('拒绝不存在的文件', () => {
    expect(() => loadUsers('/nonexistent/users.yaml')).toThrow(UsersFileError);
  });

  it('拒绝未知字段', () => {
    withUsersFile(
      `users:
  alice:
    password: scrypt$c2FsdA$aGFzaA
    roles:
      - viewer
    nickname: Al
`,
      (path) => {
        expect(() => loadUsers(path)).toThrow(/unknown user field/);
      },
    );
  });
});

describe('密码哈希', () => {
  it('哈希后能校验通过', async () => {
    const hash = await hashPassword('correct horse battery staple');
    expect(await verifyPassword('correct horse battery staple', hash)).toBe(true);
  });

  it('错误密码校验失败', async () => {
    const hash = await hashPassword('correct horse battery staple');
    expect(await verifyPassword('wrong password', hash)).toBe(false);
  });

  it('同一密码两次哈希不同（有盐）', async () => {
    const a = await hashPassword('same');
    const b = await hashPassword('same');
    expect(a).not.toBe(b);
    expect(await verifyPassword('same', a)).toBe(true);
    expect(await verifyPassword('same', b)).toBe(true);
  });

  it('格式非法的哈希校验失败而不是抛错', async () => {
    expect(await verifyPassword('x', 'not-a-hash')).toBe(false);
    expect(await verifyPassword('x', 'scrypt$bad')).toBe(false);
    expect(await verifyPassword('x', 'bcrypt$c2FsdA$aGFzaA')).toBe(false);
    expect(await verifyPassword('x', 'scrypt$$')).toBe(false);
  });
});

describe('UserDirectory', () => {
  const users = [
    {
      userId: 'alice',
      subjectId: 'alice-sub',
      displayName: 'Alice',
      roles: ['owner' as const],
      passwordHash: 'scrypt$c2FsdA$aGFzaA',
    },
    {
      userId: 'bob',
      subjectId: 'bob-sub',
      displayName: 'Bob',
      roles: ['viewer' as const],
      passwordHash: 'scrypt$c2FsdA$aGFzaA',
    },
  ];

  it('按 id 查找', () => {
    const dir = new UserDirectory(users);
    expect(dir.find('alice')?.displayName).toBe('Alice');
    expect(dir.find('nobody')).toBeUndefined();
  });

  it('角色判断', () => {
    const dir = new UserDirectory(users);
    expect(dir.hasRole('alice', 'owner')).toBe(true);
    expect(dir.hasRole('alice', 'viewer')).toBe(false);
    expect(dir.hasRole('bob', 'viewer')).toBe(true);
    expect(dir.hasRole('nobody', 'viewer')).toBe(false);
  });
});
