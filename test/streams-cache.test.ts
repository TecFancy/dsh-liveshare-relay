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

  it('同一访客名额满时淘汰自己最旧的流，而不是拒绝（刷新页面场景）', () => {
    const tracker = new StreamTracker(90_000, 2, 64);
    expect(tracker.open('share-1', 'viewer-1', 1, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'viewer-1', 2, 2_000)).toBe(true);
    // 旧页面不再轮询后，relay 收不到它的取消，只能靠淘汰让新页面接上
    expect(tracker.open('share-1', 'viewer-1', 3, 3_000)).toBe(true);
    expect(tracker.size).toBe(2);
    expect(tracker.touch('share-1', 'viewer-1', 1, 4_000)).toBe(false);
    expect(tracker.touch('share-1', 'viewer-1', 2, 4_000)).toBe(true);
    expect(tracker.touch('share-1', 'viewer-1', 3, 4_000)).toBe(true);
  });

  it('同一 (shareId,id) 重开是替换，不额外占名额', () => {
    const tracker = new StreamTracker(90_000, 1, 64);
    expect(tracker.open('share-1', 'viewer-1', 1, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'viewer-1', 1, 2_000)).toBe(true);
    expect(tracker.size).toBe(1);
  });

  it('淘汰只发生在同一访客内，不同 viewer 各自计数', () => {
    const tracker = new StreamTracker(90_000, 1, 64);
    expect(tracker.open('share-1', 'viewer-1', 1, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'viewer-2', 2, 1_000)).toBe(true);
    // viewer-1 的第二条流只淘汰它自己的第一条，viewer-2 不受影响
    expect(tracker.open('share-1', 'viewer-1', 3, 2_000)).toBe(true);
    expect(tracker.touch('share-1', 'viewer-2', 2, 2_000)).toBe(true);
    expect(tracker.touch('share-1', 'viewer-1', 1, 2_000)).toBe(false);
  });

  it('页面刷新产生的新 id 不会在 TTL 内被旧流挤掉（回归：No sessions yet 空壳）', () => {
    const tracker = new StreamTracker(90_000, 8, 64);
    for (let id = 1; id <= 8; id += 1) tracker.open('share-1', 'v1', id, 1_000);
    for (let id = 9; id <= 16; id += 1) {
      expect(tracker.open('share-1', 'v1', id, 2_000)).toBe(true);
    }
    expect(tracker.size).toBe(8);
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
  it('失败的 open 不占配额（按 share 上限拒绝）', () => {
    const tracker = new StreamTracker(90_000, 8, 2);
    expect(tracker.open('share-1', 'v1', 1, 1_000)).toBe(true);
    expect(tracker.open('share-1', 'v2', 2, 1_000)).toBe(true);
    // 每 share 上限是硬拒绝：第 3 条不同访客的流失败
    expect(tracker.open('share-1', 'v3', 3, 1_000)).toBe(false);
    // 失败的 open 不应留下记录
    expect(tracker.size).toBe(2);
    expect(tracker.owns('share-1', 'v3', 3)).toBe(false);
  });

  it('淘汰时把被淘汰的流 id 交给调用方（用于通知 owner 取消）', () => {
    const tracker = new StreamTracker(90_000, 1, 64);
    expect(tracker.open('share-1', 'v1', 7, 1_000)).toBe(true);
    const evicted: number[] = [];
    expect(tracker.open('share-1', 'v1', 8, 2_000, { onEvict: (id) => evicted.push(id) })).toBe(true);
    expect(evicted).toEqual([7]);
    expect(tracker.owns('share-1', 'v1', 7)).toBe(false);
    expect(tracker.owns('share-1', 'v1', 8)).toBe(true);
  });

  it('别的访客占着同一个流 id 时拒绝，不改归属（防 id 冲突抢占）', () => {
    const tracker = new StreamTracker(90_000, 8, 64);
    const actorA = { providerId: 'relay', tenantId: 'default', subjectId: 'a' };
    expect(tracker.open('share-1', 'viewer-A', 5, 1_000, { actor: actorA })).toBe(true);
    expect(tracker.conflict('share-1', 'viewer-B', 5)).toBe(true);
    expect(tracker.open('share-1', 'viewer-B', 5, 2_000)).toBe(false);
    expect(tracker.owns('share-1', 'viewer-A', 5)).toBe(true);
    expect(tracker.owns('share-1', 'viewer-B', 5)).toBe(false);
    expect(tracker.size).toBe(1);
  });

  it('share 名额满导致失败时，不淘汰、不改状态', () => {
    const tracker = new StreamTracker(90_000, 1, 1);
    expect(tracker.open('share-1', 'viewer-A', 1, 1_000)).toBe(true);
    // viewer-B 打开失败：share 名额已满，且淘汰别人的流不该发生
    expect(tracker.open('share-1', 'viewer-B', 2, 2_000)).toBe(false);
    expect(tracker.size).toBe(1);
    expect(tracker.owns('share-1', 'viewer-A', 1)).toBe(true);
  });

  it('touch 过的流不再是最旧的淘汰目标', () => {
    const tracker = new StreamTracker(90_000, 2, 64);
    tracker.open('share-1', 'v1', 1, 1_000);
    tracker.open('share-1', 'v1', 2, 1_100);
    tracker.touch('share-1', 'v1', 1, 2_000);
    const evicted: number[] = [];
    expect(tracker.open('share-1', 'v1', 3, 3_000, { onEvict: (id) => evicted.push(id) })).toBe(true);
    expect(evicted).toEqual([2]);
    expect(tracker.owns('share-1', 'v1', 1)).toBe(true);
  });

  it('过期流先被清理后再判 id 冲突（过期记录不会误报 409）', () => {
    const tracker = new StreamTracker(10_000, 8, 64);
    tracker.open('share-1', 'viewer-A', 5, 1_000);
    tracker.prune(20_000);
    expect(tracker.conflict('share-1', 'viewer-B', 5)).toBe(false);
    expect(tracker.open('share-1', 'viewer-B', 5, 20_000)).toBe(true);
  });

  it('prune 带回原 actor，取消时才能通过 owner 的 sameActor 校验', () => {
    const tracker = new StreamTracker(10_000, 8, 64);
    const actorA = { providerId: 'relay', tenantId: 'default', subjectId: 'a' };
    tracker.open('share-1', 'v1', 1, 1_000, { actor: actorA });
    const expired = tracker.prune(20_000);
    expect(expired).toHaveLength(1);
    expect(expired[0]?.actor).toEqual(actorA);
  });

  it('显式关闭后名额立刻释放，不需要等到淘汰', () => {
    const tracker = new StreamTracker(90_000, 1, 64);
    expect(tracker.open('share-1', 'v1', 1, 1_000)).toBe(true);
    tracker.close('share-1', 'v1', 1);
    expect(tracker.open('share-1', 'v1', 2, 2_000)).toBe(true);
    expect(tracker.size).toBe(1);
    expect(tracker.owns('share-1', 'v1', 1)).toBe(false);
  });
});
