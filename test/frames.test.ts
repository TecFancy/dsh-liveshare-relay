/**
 * 官方帧向量合同测试。
 *
 * 用官方仓库 `packages/experimental/liveshare-protocol/tests/frames/v1/` 的 11 个
 * 真实帧样例验证我们的解析逻辑。这些向量是协议的唯一权威来源。
 *
 * 来源：deepseek-ai/deepseek-harness，tag dsh-v0.2.2-rc.2，
 * 提交 ddac96760b6edf8fa0fe17cbdcf0b512f4c12b2c，MIT。
 */

import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import {
  parseGatewayFrame,
  parseRelayFrame,
  parseTunnelWorkerCommand,
  parseTunnelWorkerEvent,
} from '@deepseek-ai/dsh-experimental-liveshare-protocol';

// 向量随仓库保存，测试不依赖工作空间布局
const FRAMES_DIR = join(import.meta.dirname, 'fixtures', 'frames', 'v1');

interface FrameVector {
  readonly dir: string;
  readonly note: string;
  readonly frame: unknown;
  readonly optional: readonly string[];
}

function loadVectors(): { name: string; vector: FrameVector }[] {
  const names = readdirSync(FRAMES_DIR).filter((name) => name.endsWith('.json')).sort();
  return names.map((name) => ({
    name,
    vector: JSON.parse(readFileSync(join(FRAMES_DIR, name), 'utf8')) as FrameVector,
  }));
}

describe('官方帧向量（11 个）', () => {
  const vectors = loadVectors();

  it('11 个向量全部存在', () => {
    expect(vectors).toHaveLength(11);
  });

  it('每个向量都有 dir、note、frame 字段', () => {
    for (const { name, vector } of vectors) {
      expect(vector.dir, `${name} 缺 dir`).toBeTruthy();
      expect(vector.note, `${name} 缺 note`).toBeTruthy();
      expect(vector.frame, `${name} 缺 frame`).toBeDefined();
    }
  });

  it('relay→gateway 的 2 个向量被 parseRelayFrame 接受', () => {
    const relayVectors = vectors.filter((v) => v.vector.dir === 'relay->gateway');
    expect(relayVectors).toHaveLength(2);
    for (const { name, vector } of relayVectors) {
      const parsed = parseRelayFrame(JSON.stringify(vector.frame));
      expect(parsed, `${name} 应被 parseRelayFrame 接受`).toBeDefined();
    }
  });

  it('gateway→relay 的 1 个向量被 parseGatewayFrame 接受', () => {
    const gatewayVectors = vectors.filter((v) => v.vector.dir === 'gateway->relay');
    expect(gatewayVectors).toHaveLength(1);
    for (const { name, vector } of gatewayVectors) {
      const parsed = parseGatewayFrame(JSON.stringify(vector.frame));
      expect(parsed, `${name} 应被 parseGatewayFrame 接受`).toBeDefined();
    }
  });

  it('host→worker 的 4 个向量被 parseTunnelWorkerCommand 接受', () => {
    const hostVectors = vectors.filter((v) => v.vector.dir === 'host->worker');
    expect(hostVectors).toHaveLength(4);
    for (const { name, vector } of hostVectors) {
      const parsed = parseTunnelWorkerCommand(vector.frame);
      expect(parsed, `${name} 应被 parseTunnelWorkerCommand 接受`).toBeDefined();
    }
  });

  it('worker→host 的 4 个向量被 parseTunnelWorkerEvent 接受', () => {
    const workerVectors = vectors.filter((v) => v.vector.dir === 'worker->host');
    expect(workerVectors).toHaveLength(4);
    for (const { name, vector } of workerVectors) {
      const parsed = parseTunnelWorkerEvent(vector.frame);
      expect(parsed, `${name} 应被 parseTunnelWorkerEvent 接受`).toBeDefined();
    }
  });

  it('relay 帧的 id 是正整数', () => {
    for (const { name, vector } of vectors) {
      if (vector.dir !== 'relay->gateway' && vector.dir !== 'gateway->relay') continue;
      const frame = vector.frame as { id?: unknown };
      expect(typeof frame.id, `${name} 的 id 应是数字`).toBe('number');
      expect(Number.isSafeInteger(frame.id), `${name} 的 id 应是安全整数`).toBe(true);
      expect(Number(frame.id) > 0, `${name} 的 id 应大于 0`).toBe(true);
    }
  });
});

describe('变异测试（解析器必须拒绝畸形帧）', () => {
  it('拒绝非 JSON', () => {
    expect(parseRelayFrame('not json')).toBeUndefined();
    expect(parseGatewayFrame('not json')).toBeUndefined();
  });

  it('拒绝缺 id 的帧', () => {
    expect(parseRelayFrame(JSON.stringify({ type: 'share-rpc', body: {} }))).toBeUndefined();
  });

  it('拒绝 id 为 0 的帧', () => {
    expect(parseRelayFrame(JSON.stringify({ type: 'share-rpc', id: 0, body: {} }))).toBeUndefined();
  });

  it('拒绝 id 为负数的帧', () => {
    expect(parseRelayFrame(JSON.stringify({ type: 'share-rpc', id: -1, body: {} }))).toBeUndefined();
  });

  it('拒绝 id 为小数的帧', () => {
    expect(parseRelayFrame(JSON.stringify({ type: 'share-rpc', id: 1.5, body: {} }))).toBeUndefined();
  });

  it('拒绝未知帧类型', () => {
    expect(parseRelayFrame(JSON.stringify({ type: 'unknown', id: 1 }))).toBeUndefined();
  });

  it('拒绝状态码越界的 share-rpc-res', () => {
    expect(parseGatewayFrame(JSON.stringify({ type: 'share-rpc-res', id: 1, status: 99 }))).toBeUndefined();
    expect(parseGatewayFrame(JSON.stringify({ type: 'share-rpc-res', id: 1, status: 600 }))).toBeUndefined();
  });

  it('拒绝 accessMode 非法的 share-access-state', () => {
    const bad = {
      type: 'share-access-state',
      id: 1,
      version: 1,
      accessMode: 'bogus',
      allowedSubjectIds: [],
      sessionMode: 'view',
    };
    expect(parseRelayFrame(JSON.stringify(bad))).toBeUndefined();
  });

  it('拒绝 sessionMode 非法的 share-access-state', () => {
    const bad = {
      type: 'share-access-state',
      id: 1,
      version: 1,
      accessMode: 'open',
      allowedSubjectIds: [],
      sessionMode: 'bogus',
    };
    expect(parseRelayFrame(JSON.stringify(bad))).toBeUndefined();
  });

  it('拒绝 allowedSubjectIds 含空串的 share-access-state', () => {
    const bad = {
      type: 'share-access-state',
      id: 1,
      version: 1,
      accessMode: 'selected',
      allowedSubjectIds: [''],
      sessionMode: 'view',
    };
    expect(parseRelayFrame(JSON.stringify(bad))).toBeUndefined();
  });
});
