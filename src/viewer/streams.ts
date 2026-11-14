/**
 * 流跟踪：记录 viewer 打开的流，强制空闲 TTL 和并发上限。
 *
 * owner 侧 120 秒没被轮询就回收流。relay 必须跟踪自己这边的流状态，
 * 否则会出现「relay 以为流还在、owner 已经回收」的窗口。
 */

/** 一个被跟踪的流。 */
interface TrackedStream {
  readonly shareId: string;
  readonly viewerKey: string;
  readonly id: number;
  lastPolledAt: number;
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
   * @returns 是否允许打开。
   */
  open(shareId: string, viewerKey: string, id: number, now: number): boolean {
    this.prune(now);
    const perViewer = [...this.streams.values()].filter(
      (s) => s.shareId === shareId && s.viewerKey === viewerKey,
    ).length;
    if (perViewer >= this.maxPerViewer) return false;
    const perShare = [...this.streams.values()].filter((s) => s.shareId === shareId).length;
    if (perShare >= this.maxPerShare) return false;
    this.streams.set(this.keyOf(shareId, id), { shareId, viewerKey, id, lastPolledAt: now });
    return true;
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
  prune(now: number): { shareId: string; id: number }[] {
    const expired: { shareId: string; id: number }[] = [];
    for (const [key, stream] of this.streams) {
      if (now - stream.lastPolledAt <= this.idleTtlMs) continue;
      expired.push({ shareId: stream.shareId, id: stream.id });
      this.streams.delete(key);
    }
    return expired;
  }

  /** 当前跟踪的流数量。 */
  get size(): number {
    return this.streams.size;
  }
}
