/**
 * asset 缓存：按字节数限制的 LRU。
 *
 * 第三方 relay 的 assetCache 没有总量上限，实测能撑到 3.3GB RSS。
 * 这里用字节数计费的 LRU，超过上限就淘汰最久未用的。
 */

/** 一个缓存条目。 */
interface CacheEntry {
  readonly bytes: Buffer;
  readonly contentType: string;
  lastUsedAt: number;
}

/** 按字节数限制的 LRU 缓存。 */
export class AssetCache {
  private readonly entries = new Map<string, CacheEntry>();
  private totalBytes = 0;

  constructor(
    private readonly maxTotalBytes: number,
    private readonly maxEntryBytes: number,
  ) {}

  private keyOf(shareId: string, path: string): string {
    return `${shareId}\u0000${path}`;
  }

  /**
   * 读取一个缓存条目。
   * @param shareId - 分享 id。
   * @param path - 资源路径。
   * @param now - 当前时间。
   * @returns 条目，或 undefined。
   */
  get(shareId: string, path: string, now: number): { bytes: Buffer; contentType: string } | undefined {
    const key = this.keyOf(shareId, path);
    const entry = this.entries.get(key);
    if (entry === undefined) return undefined;
    entry.lastUsedAt = now;
    return { bytes: entry.bytes, contentType: entry.contentType };
  }

  /**
   * 写入一个缓存条目。
   *
   * 超过单条上限的直接丢弃（不缓存），超过总量上限的淘汰最久未用的。
   * @param shareId - 分享 id。
   * @param path - 资源路径。
   * @param bytes - 内容。
   * @param contentType - 媒体类型。
   * @param now - 当前时间。
   */
  set(shareId: string, path: string, bytes: Buffer, contentType: string, now: number): void {
    if (this.maxTotalBytes === 0) return;
    // 单条上限不能超过总量上限，否则一条就能撑爆缓存
    const effectiveEntryMax = Math.min(this.maxEntryBytes, this.maxTotalBytes);
    if (bytes.byteLength > effectiveEntryMax) return;

    const key = this.keyOf(shareId, path);
    const existing = this.entries.get(key);
    if (existing !== undefined) {
      this.totalBytes -= existing.bytes.byteLength;
      this.entries.delete(key);
    }

    // 淘汰直到有空间
    while (this.totalBytes + bytes.byteLength > this.maxTotalBytes && this.entries.size > 0) {
      let oldestKey: string | undefined;
      let oldestAt = Number.POSITIVE_INFINITY;
      for (const [candidateKey, candidate] of this.entries) {
        if (candidate.lastUsedAt < oldestAt) {
          oldestAt = candidate.lastUsedAt;
          oldestKey = candidateKey;
        }
      }
      if (oldestKey === undefined) break;
      const evicted = this.entries.get(oldestKey);
      if (evicted !== undefined) this.totalBytes -= evicted.bytes.byteLength;
      this.entries.delete(oldestKey);
    }

    this.entries.set(key, { bytes, contentType, lastUsedAt: now });
    this.totalBytes += bytes.byteLength;
  }

  /**
   * 清空一个分享的全部缓存（分享停止或 owner 重连时：index 与 bundle 哈希都可能变）。
   * @param shareId - 分享 id。
   */
  clearShare(shareId: string): void {
    const prefix = `${shareId}\u0000`;
    for (const [key, entry] of this.entries) {
      if (!key.startsWith(prefix)) continue;
      this.totalBytes -= entry.bytes.byteLength;
      this.entries.delete(key);
    }
  }

  /** 当前占用的字节数。 */
  get bytes(): number {
    return this.totalBytes;
  }

  /** 当前条目数。 */
  get size(): number {
    return this.entries.size;
  }
}
