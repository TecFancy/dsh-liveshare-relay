/**
 * 流跟踪：记录 viewer 打开的流，强制空闲 TTL 和并发上限。
 *
 * owner 侧 120 秒没被轮询就回收流。relay 必须跟踪自己这边的流状态，
 * 否则会出现「relay 以为流还在、owner 已经回收」的窗口。
 *
 * 取消一条流必须用**开这条流的那个 actor**：owner 的 stream-cancel 会校验
 * `sameActor`（viewer-dispatch.ts），用 relay 自己的合成身份去取消会被拒绝。
 * 所以每条流都记住开它的 actor，定时清理和淘汰都按原 actor 发取消。
 */

import type { ShareRpcActor } from '@deepseek-ai/dsh-experimental-liveshare-protocol';

/** 一个被跟踪的流。 */
interface TrackedStream {
  readonly shareId: string;
  readonly viewerKey: string;
  readonly id: number;
  /** 开这条流的读者身份；取消时原样带回，才能通过 owner 的 sameActor 校验。 */
  readonly actor: ShareRpcActor | undefined;
  lastPolledAt: number;
}

/** 打开一条流时的可选参数。 */
export interface OpenStreamOptions {
  /** 读者身份，用于之后取消时不冒充别人。 */
  readonly actor?: ShareRpcActor;
  /** 名额满时被淘汰的流 id，调用方据此通知 owner 取消。 */
  readonly onEvict?: (evictedId: number) => void;
}

/** 一条被清理或淘汰的流。 */
export interface ReleasedStream {
  readonly shareId: string;
  readonly id: number;
  readonly actor: ShareRpcActor | undefined;
}

/** 流跟踪器。 */
export class StreamTracker {
  private readonly streams = new Map<string, TrackedStream>();

  constructor(
    private readonly idleTtlMs: number,
    private readonly maxPerViewer: number,
    private readonly maxPerShare: number,
  ) {}

  private keyOf(shareId: string, id: number): string {
    return `${shareId}:${String(id)}`;
  }

  /**
   * 尝试打开一个流。
   * @param shareId - 分享 id。
   * @param viewerKey - 访客身份键。
   * @param id - 流 id。
   * @param now - 当前时间。
   * @param options - 读者身份与淘汰回调。
   * @returns 是否允许打开。
   */
  open(shareId: string, viewerKey: string, id: number, now: number, options: OpenStreamOptions = {}): boolean {
    // 兜底清理：调用方应当先用同一时间点调用 prune() 并发出取消；这里的清理只维护
    // 本地容量统计（正常情况下上一次 prune 已经清空过期项，此处什么也不做）。
    this.prune(now);
    const key = this.keyOf(shareId, id);
    // 别的访客占着同一个流 id：DSH owner 会把这个 id 判给新打开的一方，但 relay 不该
    // 因此把别人的跟踪记录改归属——那等于用 id 冲突就能抢走别人的流。这里拒绝，
    // 调用方据此答 409，而不是 429（429 会误导成配额问题）。
    const occupied = this.streams.get(key);
    if (occupied !== undefined && occupied.viewerKey !== viewerKey) return false;
    // 同一个 (shareId, id) 再次打开是替换，不是新增：DSH owner 侧也把「两页编号相同」的
    // 旧流让给新流（viewer-dispatch.ts 的 "the older one loses its stream to this open"）。
    // 计上限时必须把它排除，否则重开同一 id 会白占一个名额。
    const others = [...this.streams.entries()].filter(
      ([entryKey, stream]) => entryKey !== key && stream.shareId === shareId,
    );
    const perViewer = others.filter(([, stream]) => stream.viewerKey === viewerKey);
    const willEvict = perViewer.length >= this.maxPerViewer;
    // 先判断这次 open 最终会不会成功（淘汰会腾出一个 share 名额），再决定要不要淘汰：
    // 如果 share 上限无论如何都会拒绝，就不能白取消一条这位访客正在用的流。
    const projectedShareCount = others.length - (willEvict ? 1 : 0);
    if (projectedShareCount >= this.maxPerShare) return false;
    if (willEvict) {
      // 名额满了：淘汰这位访客自己最久没被轮询的流，接住新流。
      //
      // 页面刷新/关闭后不再轮询的流就是死流，但 relay 收不到它的取消（浏览器不会保证
      // beforeunload 的请求送达），只能等到空闲 TTL。若在这里直接 429，新页面在
      // TTL 内会一条流都开不起来（表现为侧栏「No sessions yet」的空壳）。
      // 客户端把「流丢失」当作可重开的传输失败（viewer-carrier.ts 注释），所以淘汰能自愈；
      // 只淘汰同一访客自己的流，不会干扰其他访客。
      const victim = perViewer.sort((a, b) => a[1].lastPolledAt - b[1].lastPolledAt)[0];
      if (victim === undefined) return false;
      this.streams.delete(victim[0]);
      // 只删本地记录不够：owner 那边还挂着这条流，要等它自己的 120s 空闲 TTL 才回收。
      options.onEvict?.(victim[1].id);
    }
    this.streams.set(key, { shareId, viewerKey, id, actor: options.actor, lastPolledAt: now });
    return true;
  }

  /**
   * 判断一个流 id 是否已被**其他访客**占用。
   *
   * 单独暴露是为了让调用方在 `open` 之前区分「配额拒绝」和「id 冲突」，给出不同状态码。
   * @param shareId - 分享 id。
   * @param viewerKey - 访客身份键。
   * @param id - 流 id。
   * @returns 是否与其他访客冲突。
   */
  conflict(shareId: string, viewerKey: string, id: number): boolean {
    const existing = this.streams.get(this.keyOf(shareId, id));
    return existing !== undefined && existing.viewerKey !== viewerKey;
  }

  /**
   * 记录一次轮询，刷新空闲计时。
   *
   * **必须校验 viewer 归属**：否则一个访客能刷新别人的流的空闲计时，
   * 让别人的流永不过期。
   * @param shareId - 分享 id。
   * @param viewerKey - 访客身份键。
   * @param id - 流 id。
   * @param now - 当前时间。
   * @returns 流是否存在且属于该访客。
   */
  touch(shareId: string, viewerKey: string, id: number, now: number): boolean {
    const stream = this.streams.get(this.keyOf(shareId, id));
    if (stream === undefined) return false;
    if (stream.viewerKey !== viewerKey) return false;
    stream.lastPolledAt = now;
    return true;
  }

  /**
   * 关闭一个流。
   *
   * **必须校验 viewer 归属**：否则一个访客能取消别人的流。
   * @param shareId - 分享 id。
   * @param viewerKey - 访客身份键。
   * @param id - 流 id。
   * @returns 是否真的关闭了一个属于该访客的流。
   */
  close(shareId: string, viewerKey: string, id: number): boolean {
    const key = this.keyOf(shareId, id);
    const stream = this.streams.get(key);
    if (stream === undefined) return false;
    if (stream.viewerKey !== viewerKey) return false;
    this.streams.delete(key);
    return true;
  }

  /**
   * 判断一个流是否属于某个访客。
   * @param shareId - 分享 id。
   * @param viewerKey - 访客身份键。
   * @param id - 流 id。
   * @returns 是否属于。
   */
  owns(shareId: string, viewerKey: string, id: number): boolean {
    const stream = this.streams.get(this.keyOf(shareId, id));
    return stream !== undefined && stream.viewerKey === viewerKey;
  }

  /**
   * 关闭一个分享的全部流（分享停止时）。
   * @param shareId - 分享 id。
   * @returns 被关闭的流 id 列表。
   */
  closeShare(shareId: string): number[] {
    const closed: number[] = [];
    for (const [key, stream] of this.streams) {
      if (stream.shareId !== shareId) continue;
      closed.push(stream.id);
      this.streams.delete(key);
    }
    return closed;
  }

  /**
   * 清理空闲超时的流。
   * @param now - 当前时间。
   * @returns 被清理的流列表（调用方据此通知 owner 取消）。
   */
  prune(now: number): ReleasedStream[] {
    const expired: ReleasedStream[] = [];
    for (const [key, stream] of this.streams) {
      if (now - stream.lastPolledAt <= this.idleTtlMs) continue;
      expired.push({ shareId: stream.shareId, id: stream.id, actor: stream.actor });
      this.streams.delete(key);
    }
    return expired;
  }

  /** 当前跟踪的流数量。 */
  get size(): number {
    return this.streams.size;
  }
}
