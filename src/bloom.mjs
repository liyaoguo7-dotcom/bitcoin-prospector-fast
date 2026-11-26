// 布隆过滤器：我们自己的格式 filter.bin。
// 文件头 64 字节：魔数 BTPF(4) | 版本 uint32LE(4) | m 总位数 uint64LE(8)
//   | k 哈希次数 uint32LE(4) | n 条目数 uint64LE(8) | 来源区块高度 uint32LE(4)
//   | 位数组 SHA256(32)；后面是位数组。
// 参数：每条目 19.17 位，k=14，目标误报率 0.01%。
// 哈希用 double hashing：对条目字节算一次 SHA256，前 4 字节为 h1、
// 接下来 4 字节为 h2（强制奇数），第 i 个位置是 (h1 + i*h2) mod m。
import crypto from 'node:crypto';
import fs from 'node:fs';

export const HEADER_SIZE = 64;
export const MAGIC = 'BTPF';
export const VERSION = 1;
export const BITS_PER_ITEM = 19.17;
export const DEFAULT_K = 14;

export class BloomFilter {
  constructor({ m, k, n, blockHeight, bits }) {
    this.m = m; // 总位数（Number，57M 条目时约 1.1e9，安全）
    this.k = k;
    this.n = n;
    this.blockHeight = blockHeight;
    this.bits = bits; // Uint8Array / Buffer
  }

  static create(n, { blockHeight = 0, k = DEFAULT_K } = {}) {
    // m 向上取整到 8 的倍数，位数组正好是整数个字节。
    const m = Math.ceil((n * BITS_PER_ITEM) / 8) * 8;
    return new BloomFilter({
      m,
      k,
      n,
      blockHeight,
      bits: new Uint8Array(Math.ceil(m / 8)),
    });
  }

  positions(entryBytes) {
    const h = crypto.createHash('sha256').update(entryBytes).digest();
    const h1 = h.readUInt32BE(0);
    // 注意：readUInt32BE 返回无符号数，但 `| 1` 会把它转成有符号 int32，
    // 高位是 1 时 h2 会变负数，位置算出来就是负的，布隆会漏报。
    // `>>> 0` 转回无符号数。
    const h2 = (h.readUInt32BE(4) | 1) >>> 0;
    const out = new Array(this.k);
    for (let i = 0; i < this.k; i++) out[i] = (h1 + i * h2) % this.m;
    return out;
  }

  add(entryBytes) {
    for (const p of this.positions(entryBytes)) {
      this.bits[p >> 3] |= 1 << (p & 7);
    }
  }

  has(entryBytes) {
    for (const p of this.positions(entryBytes)) {
      if ((this.bits[p >> 3] & (1 << (p & 7))) === 0) return false;
    }
    return true;
  }

  save(filePath) {
    const header = Buffer.alloc(HEADER_SIZE);
    header.write(MAGIC, 0, 'ascii');
    header.writeUInt32LE(VERSION, 4);
    header.writeBigUInt64LE(BigInt(this.m), 8);
    header.writeUInt32LE(this.k, 16);
    header.writeBigUInt64LE(BigInt(this.n), 20);
    header.writeUInt32LE(this.blockHeight >>> 0, 28);
    const sum = crypto.createHash('sha256').update(this.bits).digest();
    sum.copy(header, 32);
    fs.writeFileSync(filePath, Buffer.concat([header, Buffer.from(this.bits)]));
  }

  static load(filePath) {
    const data = fs.readFileSync(filePath);
    if (data.length < HEADER_SIZE) throw new Error(`过滤器文件太小: ${filePath}`);
    if (data.toString('ascii', 0, 4) !== MAGIC)
      throw new Error(`过滤器魔数不对: ${filePath}`);
    const version = data.readUInt32LE(4);
    if (version !== VERSION) throw new Error(`过滤器版本不支持: ${version}`);
    const m = Number(data.readBigUInt64LE(8));
    const k = data.readUInt32LE(16);
    const n = Number(data.readBigUInt64LE(20));
    const blockHeight = data.readUInt32LE(28);
    const bits = data.subarray(HEADER_SIZE);
    if (bits.length !== Math.ceil(m / 8))
      throw new Error(`过滤器位数组长度不对：应为 ${Math.ceil(m / 8)}，实为 ${bits.length}`);
    const expect = crypto.createHash('sha256').update(bits).digest();
    if (!expect.equals(data.subarray(32, 64)))
      throw new Error('过滤器 SHA256 校验失败，文件可能损坏');
    return new BloomFilter({ m, k, n, blockHeight, bits: Buffer.from(bits) });
  }
}
