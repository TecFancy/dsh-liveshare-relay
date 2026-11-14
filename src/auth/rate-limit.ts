/**
 * 登录限速：按 key（用户 id 或 IP）分桶，窗口内超过阈值就拒绝。
 *
 * 第三方 relay 完全没有限速，这是它的缺陷之一。这里补上。
 * 设计上刻意简单：内存 Map + 滑动窗口，不做持久化——重启后清零是可接受的，
 * 因为攻击者无法通过触发重启来绕过（重启需要运维权限）。
 */

/** 一个桶的状态。 */
interface Bucket {
  /** 窗口内失败的时间戳。 */
  failures: number[];
}

/** 限速器。 */
export class RateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  constructor(
    private readonly maxAttempts: number,
    private readonly windowMs: number,
  ) {}

  /**
   * 判断一个 key 是否已被锁定。
   * @param key - 分桶键。
   * @param now - 当前时间。
   * @returns 是否应拒绝。
   */
  isBlocked(key: string, now: number): boolean {
    const bucket = this.buckets.get(key);
    if (bucket === undefined) return false;
    this.pruneBucket(bucket, now);
    return bucket.failures.length >= this.maxAttempts;
  }

  /**
   * 记录一次失败。
   * @param key - 分桶键。
   * @param now - 当前时间。
   */
  recordFailure(key: string, now: number): void {
    let bucket = this.buckets.get(key);
    if (bucket === undefined) {
      bucket = { failures: [] };
      this.buckets.set(key, bucket);
    }
    this.pruneBucket(bucket, now);
    bucket.failures.push(now);
  }

  /**
   * 成功后清空该 key 的失败记录。
   * @param key - 分桶键。
   */
  recordSuccess(key: string): void {
    this.buckets.delete(key);
  }

  /**
   * 还需要多久才能重试。
   * @param key - 分桶键。
   * @param now - 当前时间。
   * @returns 毫秒数，0 表示可以立即重试。
   */
  retryAfterMs(key: string, now: number): number {
    const bucket = this.buckets.get(key);
    if (bucket === undefined) return 0;
    this.pruneBucket(bucket, now);
    if (bucket.failures.length < this.maxAttempts) return 0;
    const oldest = bucket.failures[0];
    if (oldest === undefined) return 0;
    return Math.max(0, oldest + this.windowMs - now);
  }

  /**
   * 清理所有桶里的过期记录，防止内存无限增长。
   *
   * 空桶会被删除。调用方应该定期调用（例如每分钟一次），
   * 否则大量一次性 key（如扫描器用不同 IP 尝试）会让 Map 无限增长。
   * @param now - 当前时间。
   */
  prune(now: number): void {
    for (const [key, bucket] of this.buckets) {
      this.pruneBucket(bucket, now);
      if (bucket.failures.length === 0) this.buckets.delete(key);
    }
  }

  /** 当前桶数量，用于监控和测试。 */
  get size(): number {
    return this.buckets.size;
  }

  private pruneBucket(bucket: Bucket, now: number): void {
    const cutoff = now - this.windowMs;
    bucket.failures = bucket.failures.filter((at) => at > cutoff);
  }
}
