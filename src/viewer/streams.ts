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
   * @param shareId - 分享 id。
   * @param id - 流 id。
   * @param now - 当前时间。
   * @returns 流是否存在。
   */
  touch(shareId: string, id: number, now: number): boolean {
    const stream = this.streams.get(this.keyOf(shareId, id));
    if (stream === undefined) return false;
    stream.lastPolledAt = now;
    return true;
  }

  /**
   * 关闭一个流。
   * @param shareId - 分享 id。
   * @param id - 流 id。
   */
  close(shareId: string, id: number): void {
    this.streams.delete(this.keyOf(shareId, id));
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
