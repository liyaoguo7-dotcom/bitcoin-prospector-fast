// 精确名单：防布隆误报。两个定长排序二进制文件：
//   legacy.bin：20 字节 hash160 + 8 字节小端余额（聪），每条 28 字节
//   taproot.bin：32 字节 x 坐标 + 8 字节小端余额（聪），每条 40 字节
// 按 key 字节排序，查找用二分查找 + pread，不把整个文件读进内存。
import fs from 'node:fs';

export class ExactList {
  constructor({ fd, keyLen, count, filePath }) {
    this.fd = fd;
    this.keyLen = keyLen;
    this.recordLen = keyLen + 8;
    this.count = count;
    this.filePath = filePath;
  }

  // entries: [{ key: Buffer, balance: BigInt }]，排序、按键去重（余额相加）后写入。
  static async build(entries, filePath, keyLen) {
    const sorted = [...entries].sort((a, b) => Buffer.compare(a.key, b.key));
    const merged = [];
    for (const e of sorted) {
      const last = merged[merged.length - 1];
      if (last && last.key.equals(e.key)) last.balance += e.balance;
      else merged.push({ key: Buffer.from(e.key), balance: BigInt(e.balance) });
    }
    const buf = Buffer.alloc(merged.length * (keyLen + 8));
    merged.forEach((e, i) => {
      e.key.copy(buf, i * (keyLen + 8));
      buf.writeBigUInt64LE(e.balance, i * (keyLen + 8) + keyLen);
    });
    await fs.promises.writeFile(filePath, buf);
    return { count: merged.length, bytes: buf.length };
  }

  static async open(filePath, keyLen) {
    const fd = await fs.promises.open(filePath, 'r');
    const stat = await fd.stat();
    const recordLen = keyLen + 8;
    if (stat.size % recordLen !== 0) {
      await fd.close();
      throw new Error(`精确名单文件大小不是记录长度的整数倍: ${filePath}`);
    }
    return new ExactList({
      fd,
      keyLen,
      count: stat.size / recordLen,
      filePath,
    });
  }

  // 二分查找；命中返回余额 BigInt，否则返回 null。
  async lookup(key) {
    let lo = 0;
    let hi = this.count - 1;
    const rec = Buffer.alloc(this.recordLen);
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      await this.fd.read(rec, 0, this.recordLen, mid * this.recordLen);
      const cmp = Buffer.compare(key, rec.subarray(0, this.keyLen));
      if (cmp === 0) return rec.readBigUInt64LE(this.keyLen);
      if (cmp < 0) hi = mid - 1;
      else lo = mid + 1;
    }
    return null;
  }

  async close() {
    await this.fd.close();
  }
}
