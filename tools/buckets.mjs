// 分桶写入 / 读取：把解析出的 (key, balance) 记录按 key 首字节分桶落盘，
// 让 5700 万条目的聚合能在有限内存里流式完成。
// 记录格式（与 src/exact.mjs 的精确名单一致）：key 原始字节 + 8 字节小端余额（聪）。
//   legacy：20 字节 key，记录 28 字节；taproot：32 字节 key，记录 40 字节。
import fs from 'node:fs';
import path from 'node:path';

export const BUCKET_COUNT = 64;
export const KEY_LEN = { legacy: 20, taproot: 32 };

export function bucketIndex(key) {
  return key[0] >> 2; // 首字节的高 6 位，0..63
}

function bucketPath(dir, kind, i) {
  return path.join(dir, `${kind}-${String(i).padStart(2, '0')}.bin`);
}

// 写：每桶一个累积缓冲区，满了就 writeSync 追加。128 个 fd 常开。
export class BucketWriter {
  constructor(dir) {
    this.dir = dir;
    fs.mkdirSync(dir, { recursive: true });
    this.acc = {}; // kind -> [Buffer(256KB) x 64], off
    this.fds = {};
    for (const kind of ['legacy', 'taproot']) {
      this.acc[kind] = [];
      this.fds[kind] = [];
      for (let i = 0; i < BUCKET_COUNT; i++) {
        const p = bucketPath(dir, kind, i);
        this.fds[kind][i] = fs.openSync(p, 'w');
        this.acc[kind][i] = { buf: Buffer.alloc(1 << 18), off: 0 };
      }
    }
    this.written = { legacy: 0, taproot: 0 };
  }

  write(kind, key, balance) {
    const keyLen = KEY_LEN[kind];
    const recLen = keyLen + 8;
    const a = this.acc[kind][bucketIndex(key)];
    if (a.off + recLen > a.buf.length) this._flushOne(kind, bucketIndex(key));
    key.copy(a.buf, a.off);
    a.buf.writeBigUInt64LE(BigInt(balance), a.off + keyLen);
    a.off += recLen;
    this.written[kind]++;
  }

  _flushOne(kind, i) {
    const a = this.acc[kind][i];
    if (a.off === 0) return;
    fs.writeSync(this.fds[kind][i], a.buf, 0, a.off);
    a.off = 0;
  }

  close() {
    for (const kind of ['legacy', 'taproot']) {
      for (let i = 0; i < BUCKET_COUNT; i++) {
        this._flushOne(kind, i);
        fs.closeSync(this.fds[kind][i]);
      }
    }
  }
}

// 读一桶：返回 Map<hex, BigInt>（同一 key 的余额已相加）。
export function readBucket(dir, kind, i) {
  const keyLen = KEY_LEN[kind];
  const recLen = keyLen + 8;
  const data = fs.readFileSync(bucketPath(dir, kind, i));
  if (data.length % recLen !== 0) {
    throw new Error(`分桶文件大小不对: ${bucketPath(dir, kind, i)}`);
  }
  const map = new Map();
  for (let off = 0; off < data.length; off += recLen) {
    const key = data.subarray(off, off + keyLen);
    const bal = data.readBigUInt64LE(off + keyLen);
    const hex = key.toString('hex');
    const prev = map.get(hex);
    if (prev === undefined) map.set(hex, { key: Buffer.from(key), balance: bal });
    else prev.balance += bal;
  }
  return map;
}

export function bucketFile(dir, kind, i) {
  return bucketPath(dir, kind, i);
}
