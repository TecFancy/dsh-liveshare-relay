/**
 * 流跟踪与缓存测试：TTL、并发上限、LRU 淘汰。
 */

import { describe, expect, it } from 'vitest';
import { StreamTracker } from '../src/viewer/streams.js';
import { AssetCache } from '../src/viewer/cache.js';

describe('StreamTracker', () => {
  it('打开流后 size 增加', () => {
    const tracker = new StreamTracker(90_000, 8, 64);
    expect(tracker.open('share-1', 'viewer-1', 1, 1_000)).toBe(true);
    expect(tracker.size).toBe(1);
  });

  it('超过每 viewer 上限时拒绝', () => {
    const tracker = new StreamTracker(90_000, 2, 64);
    expect(tracker.open('share-1', 'viewer-1', 1, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'viewer-1', 2, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'viewer-1', 3, 1_000)).toBe(false);
  });

  it('不同 viewer 各自计数', () => {
    const tracker = new StreamTracker(90_000, 1, 64);
    expect(tracker.open('share-1', 'viewer-1', 1, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'viewer-2', 2, 1_000)).toBe(true);
  });

  it('超过每 share 上限时拒绝', () => {
    const tracker = new StreamTracker(90_000, 8, 2);
    expect(tracker.open('share-1', 'v1', 1, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'v2', 2, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'v3', 3, 1_000)).toBe(false);
  });

  it('touch 刷新空闲计时', () => {
    const tracker = new StreamTracker(10_000, 8, 64);
    tracker.open('share-1', 'v1', 1, 1_000);
    tracker.touch('share-1', 'v1', 1, 9_000);
    // 从 9000 算起还没超时
    expect(tracker.prune(15_000)).toHaveLength(0);
  });

  it('空闲超时被清理', () => {
    const tracker = new StreamTracker(10_000, 8, 64);
    tracker.open('share-1', 'v1', 1, 1_000);
    const expired = tracker.prune(12_000);
    expect(expired).toHaveLength(1);
    expect(expired[0]?.id).toBe(1);
    expect(tracker.size).toBe(0);
  });

  it('close 移除流', () => {
    const tracker = new StreamTracker(90_000, 8, 64);
    tracker.open('share-1', 'v1', 1, 1_000);
    tracker.close('share-1', 'v1', 1);
    expect(tracker.size).toBe(0);
  });

  it('closeShare 关闭该分享全部流', () => {
    const tracker = new StreamTracker(90_000, 8, 64);
    tracker.open('share-1', 'v1', 1, 1_000);
    tracker.open('share-1', 'v2', 2, 1_000);
    tracker.open('share-2', 'v1', 3, 1_000);
    const closed = tracker.closeShare('share-1');
    expect(closed.sort()).toEqual([1, 2]);
    expect(tracker.size).toBe(1);
  });

  it('touch 不存在的流返回 false', () => {
    const tracker = new StreamTracker(90_000, 8, 64);
    expect(tracker.touch('share-1', 'v1', 999, 1_000)).toBe(false);
  });

  it('touch 别人的流返回 false（防刷新他人空闲计时）', () => {
    const tracker = new StreamTracker(90_000, 8, 64);
    tracker.open('share-1', 'viewer-1', 1, 1_000);
    expect(tracker.touch('share-1', 'viewer-2', 1, 2_000)).toBe(false);
    expect(tracker.touch('share-1', 'viewer-1', 1, 2_000)).toBe(true);
  });

  it('close 别人的流返回 false（防取消他人流）', () => {
    const tracker = new StreamTracker(90_000, 8, 64);
    tracker.open('share-1', 'viewer-1', 1, 1_000);
    expect(tracker.close('share-1', 'viewer-2', 1)).toBe(false);
    expect(tracker.size).toBe(1);
    expect(tracker.close('share-1', 'viewer-1', 1)).toBe(true);
    expect(tracker.size).toBe(0);
  });

  it('owns 判断归属', () => {
    const tracker = new StreamTracker(90_000, 8, 64);
    tracker.open('share-1', 'viewer-1', 1, 1_000);
    expect(tracker.owns('share-1', 'viewer-1', 1)).toBe(true);
    expect(tracker.owns('share-1', 'viewer-2', 1)).toBe(false);
    expect(tracker.owns('share-1', 'viewer-1', 999)).toBe(false);
  });
});

describe('AssetCache', () => {
  it('写入后能读出', () => {
    const cache = new AssetCache(1024, 512);
    const bytes = Buffer.from('hello');
    cache.set('share-1', 'assets/a.js', bytes, 'text/javascript', 1_000);
    const got = cache.get('share-1', 'assets/a.js', 2_000);
    expect(got?.bytes.toString()).toBe('hello');
    expect(got?.contentType).toBe('text/javascript');
  });

  it('不同分享的缓存互不影响', () => {
    const cache = new AssetCache(1024, 512);
    cache.set('share-1', 'assets/a.js', Buffer.from('one'), 'text/javascript', 1_000);
    cache.set('share-2', 'assets/a.js', Buffer.from('two'), 'text/javascript', 1_000);
    expect(cache.get('share-1', 'assets/a.js', 2_000)?.bytes.toString()).toBe('one');
    expect(cache.get('share-2', 'assets/a.js', 2_000)?.bytes.toString()).toBe('two');
  });

  it('超过单条上限的不缓存', () => {
    const cache = new AssetCache(1024, 10);
    cache.set('share-1', 'big', Buffer.alloc(20), 'application/octet-stream', 1_000);
    expect(cache.get('share-1', 'big', 2_000)).toBeUndefined();
  });

  it('超过总量上限时淘汰最久未用的', () => {
    const cache = new AssetCache(100, 100);
    cache.set('share-1', 'a', Buffer.alloc(40), 'x', 1_000);
    cache.set('share-1', 'b', Buffer.alloc(40), 'x', 2_000);
    // 访问 a，让 b 成为最久未用
    cache.get('share-1', 'a', 3_000);
    cache.set('share-1', 'c', Buffer.alloc(40), 'x', 4_000);
    // b 应该被淘汰
    expect(cache.get('share-1', 'b', 5_000)).toBeUndefined();
    expect(cache.get('share-1', 'a', 5_000)).toBeDefined();
    expect(cache.get('share-1', 'c', 5_000)).toBeDefined();
  });

  it('总量不超过上限', () => {
    const cache = new AssetCache(100, 100);
    for (let i = 0; i < 10; i++) {
      cache.set('share-1', `f${String(i)}`, Buffer.alloc(30), 'x', i * 1_000);
    }
    expect(cache.bytes).toBeLessThanOrEqual(100);
  });

  it('clearShare 清空该分享的缓存', () => {
    const cache = new AssetCache(1024, 512);
    cache.set('share-1', 'a', Buffer.alloc(10), 'x', 1_000);
    cache.set('share-2', 'b', Buffer.alloc(10), 'x', 1_000);
    cache.clearShare('share-1');
    expect(cache.get('share-1', 'a', 2_000)).toBeUndefined();
    expect(cache.get('share-2', 'b', 2_000)).toBeDefined();
  });

  it('maxTotalBytes 为 0 时禁用缓存', () => {
    const cache = new AssetCache(0, 512);
    cache.set('share-1', 'a', Buffer.alloc(10), 'x', 1_000);
    expect(cache.get('share-1', 'a', 2_000)).toBeUndefined();
  });

  it('重复写入同一 key 不重复计费', () => {
    const cache = new AssetCache(1024, 512);
    cache.set('share-1', 'a', Buffer.alloc(10), 'x', 1_000);
    cache.set('share-1', 'a', Buffer.alloc(10), 'x', 2_000);
    expect(cache.bytes).toBe(10);
    expect(cache.size).toBe(1);
  });
});

describe('AssetCache 边界（复核发现的问题）', () => {
  it('单条上限大于总量上限时不绕过总量', () => {
    // 配置：单条允许 1000，但总量只有 100
    const cache = new AssetCache(100, 1000);
    cache.set('share-1', 'big', Buffer.alloc(500), 'x', 1_000);
    // 500 > 100（总量），必须拒绝
    expect(cache.get('share-1', 'big', 2_000)).toBeUndefined();
    expect(cache.bytes).toBe(0);
  });

  it('恰好等于总量上限的条目可以缓存', () => {
    const cache = new AssetCache(100, 1000);
    cache.set('share-1', 'exact', Buffer.alloc(100), 'x', 1_000);
    expect(cache.get('share-1', 'exact', 2_000)).toBeDefined();
    expect(cache.bytes).toBe(100);
  });
});

describe('StreamTracker 配额（复核发现的问题）', () => {
  it('失败的 open 不占配额', () => {
    const tracker = new StreamTracker(90_000, 2, 64);
    // 开满 2 个
    expect(tracker.open('share-1', 'v1', 1, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'v1', 2, 1_000)).toBe(true);
    // 第 3 个失败
    expect(tracker.open('share-1', 'v1', 3, 1_000)).toBe(false);
    // 失败的 open 不应留下记录
    expect(tracker.size).toBe(2);
    expect(tracker.owns('share-1', 'v1', 3)).toBe(false);
  });

  it('关闭一个流后可以再开', () => {
    const tracker = new StreamTracker(90_000, 1, 64);
    expect(tracker.open('share-1', 'v1', 1, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'v1', 2, 1_000)).toBe(false);
    tracker.close('share-1', 'v1', 1);
    expect(tracker.open('share-1', 'v1', 2, 2_000)).toBe(true);
  });
});
