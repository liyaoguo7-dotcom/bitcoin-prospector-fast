// 流式解析 Bitcoin Core dumptxoutset 快照（utxo-937817.dat，版本 2 格式），
// 把每条 UTXO 的 scriptPubKey 归类后写入分桶文件，供流式建过滤器用。
// 格式来源：Bitcoin Core 自带的 contrib/utxo-tools/utxo_to_sqlite.py（v29.1，
// 与出快照的 Core v29 同代），不是凭印象：
//   头 51 字节：魔数 'utxo\xff'(5) | 版本 uint16LE(2) | 网络魔数(4)
//               | base blockhash(32) | UTXO 总数 uint64LE(8)
//   每组：txid(32) | 该 txid 的 UTXO 数 compactSize
//   每条：vout compactSize | code varint（height=code>>1，coinbase=code&1）
//         | 金额 varint（DecompressAmount）| 脚本 varint（DecompressScript）
//   DecompressScript 的 size：0=P2PKH，1=P2SH，2/3=P2PK 压缩，4/5=P2PK 非压缩，
//   >=6 时 size-6 是原始脚本长度。
// 用法：node tools/parse-snapshot.mjs <utxo.dat> <分桶目录>
import fs from 'node:fs';
import path from 'node:path';
import { BucketWriter } from './buckets.mjs';

const CHUNK = 1 << 23; // 8MB 读缓冲

class Reader {
  constructor(fd) {
    this.fd = fd;
    this.buf = Buffer.alloc(CHUNK);
    this.pos = 0;
    this.len = 0;
    this.eof = false;
  }
  fill() {
    if (this.pos > 0) {
      this.buf.copy(this.buf, 0, this.pos, this.len);
      this.len -= this.pos;
      this.pos = 0;
    }
    const n = fs.readSync(this.fd, this.buf, this.len, this.buf.length - this.len, null);
    this.len += n;
    if (n === 0) this.eof = true;
  }
  need(k) {
    while (this.len - this.pos < k) {
      if (this.eof) throw new Error(`文件意外结束（还需要 ${k} 字节）`);
      this.fill();
    }
  }
  u8() {
    this.need(1);
    return this.buf[this.pos++];
  }
  bytes(k) {
    this.need(k);
    const b = this.buf.subarray(this.pos, this.pos + k);
    this.pos += k;
    return b;
  }
  skip(k) {
    this.need(k);
    this.pos += k;
  }
  u16le() {
    this.need(2);
    const v = this.buf.readUInt16LE(this.pos);
    this.pos += 2;
    return v;
  }
  u64le() {
    this.need(8);
    const v = this.buf.readBigUInt64LE(this.pos);
    this.pos += 8;
    return v;
  }
  // Bitcoin ReadVarInt：每字节低 7 位累加，高位为 1 时 n 再加 1 继续。
  varint() {
    let n = 0;
    for (;;) {
      const b = this.u8();
      n = n * 128 + (b & 0x7f);
      if (b & 0x80) n += 1;
      else return n;
    }
  }
  compactSize() {
    const b = this.u8();
    if (b < 253) return b;
    if (b === 253) return this.u16le();
    if (b === 254) {
      this.need(4);
      const v = this.buf.readUInt32LE(this.pos);
      this.pos += 4;
      return v;
    }
    return Number(this.u64le());
  }
}

// Bitcoin CompressAmount 的逆运算（见 Core compressor.cpp）。
function decompressAmount(x) {
  if (x === 0) return 0;
  x -= 1;
  let e = x % 10;
  x = Math.floor(x / 10);
  let n;
  if (e < 9) {
    const d = (x % 9) + 1;
    x = Math.floor(x / 9);
    n = x * 10 + d;
  } else {
    n = x + 1;
  }
  while (e > 0) {
    n *= 10;
    e -= 1;
  }
  return n;
}

async function main() {
  const [datPath, bucketDir] = process.argv.slice(2);
  if (!datPath || !bucketDir) {
    console.error('用法：node tools/parse-snapshot.mjs <utxo.dat> <分桶目录>');
    process.exit(2);
  }
  const t0 = Date.now();
  const fd = fs.openSync(datPath, 'r');
  const r = new Reader(fd);

  // ---- 头 ----
  const magic = r.bytes(5);
  if (!magic.equals(Buffer.from('utxo\xff', 'latin1'))) {
    throw new Error(`魔数不对：${magic.toString('hex')}`);
  }
  const version = r.u16le();
  if (version !== 2) throw new Error(`版本不支持：${version}（只要版本 2）`);
  const netMagic = r.bytes(4);
  if (!netMagic.equals(Buffer.from('f9beb4d9', 'hex'))) {
    throw new Error(`网络魔数不对：${netMagic.toString('hex')}（只要主网 f9beb4d9）`);
  }
  const baseHash = Buffer.from(r.bytes(32)).reverse().toString('hex');
  const totalCoins = Number(r.u64le());
  console.log(`头校验通过：版本 ${version}，主网，base block ${baseHash}，UTXO 总数 ${totalCoins}`);

  const writer = new BucketWriter(bucketDir);
  const stats = {
    coins: 0,
    groups: 0,
    totalSupplySats: 0,
    maxAmountSats: 0,
    zeroValue: 0,
    p2pkh: 0,
    p2sh: 0,
    p2wpkh: 0,
    p2tr: 0,
    p2wsh: 0,
    p2pk: 0,
    other: 0,
    otherExamples: {},
  };

  let coinsLeftInGroup = 0;
  for (let coinIdx = 0; coinIdx < totalCoins; coinIdx++) {
    if (coinsLeftInGroup === 0) {
      r.skip(32); // txid（解析不需要，只跳过）
      coinsLeftInGroup = r.compactSize();
      stats.groups++;
      if (coinsLeftInGroup === 0) throw new Error(`第 ${coinIdx} 条：某 txid 的 UTXO 数为 0`);
    }
    r.compactSize(); // vout（解析不需要，只跳过）
    const code = r.varint();
    // height = code >> 1，coinbase = code & 1（这里不需要，只验证 code 合理）
    if (code < 0 || code > 0xffffffff) throw new Error(`第 ${coinIdx} 条：code 异常 ${code}`);
    const amount = decompressAmount(r.varint());
    stats.totalSupplySats += amount;
    if (amount > stats.maxAmountSats) stats.maxAmountSats = amount;
    if (amount === 0) stats.zeroValue++;

    const size = r.varint();
    if (size === 0) {
      // P2PKH：直接 20 字节 hash160
      writer.write('legacy', r.bytes(20), amount);
      stats.p2pkh++;
    } else if (size === 1) {
      // P2SH：直接 20 字节 script hash
      writer.write('legacy', r.bytes(20), amount);
      stats.p2sh++;
    } else if (size === 2 || size === 3) {
      r.skip(32); // P2PK 压缩公钥 x 坐标：我们不查 P2PK 地址
      stats.p2pk++;
    } else if (size === 4 || size === 5) {
      r.skip(32); // P2PK 非压缩公钥 x 坐标
      stats.p2pk++;
    } else {
      const rawLen = size - 6;
      if (rawLen > 10000) throw new Error(`第 ${coinIdx} 条：脚本过长 ${rawLen}`);
      const raw = r.bytes(rawLen);
      if (rawLen === 22 && raw[0] === 0x00 && raw[1] === 0x14) {
        writer.write('legacy', raw.subarray(2, 22), amount); // P2WPKH
        stats.p2wpkh++;
      } else if (rawLen === 34 && raw[0] === 0x51 && raw[1] === 0x20) {
        writer.write('taproot', raw.subarray(2, 34), amount); // P2TR
        stats.p2tr++;
      } else if (rawLen === 34 && raw[0] === 0x00 && raw[1] === 0x20) {
        stats.p2wsh++; // P2WSH：不查
      } else if (
        rawLen === 25 && raw[0] === 0x76 && raw[1] === 0xa9 && raw[2] === 0x14 &&
        raw[23] === 0x88 && raw[24] === 0xac
      ) {
        writer.write('legacy', raw.subarray(3, 23), amount); // 原始 P2PKH（理论上不出现）
        stats.p2pkh++;
      } else if (
        rawLen === 23 && raw[0] === 0xa9 && raw[1] === 0x14 && raw[22] === 0x87
      ) {
        writer.write('legacy', raw.subarray(2, 22), amount); // 原始 P2SH（理论上不出现）
        stats.p2sh++;
      } else {
        stats.other++;
        const k = `len${rawLen}_op${raw[0]?.toString(16) ?? 'empty'}`;
        if (!stats.otherExamples[k]) stats.otherExamples[k] = 1;
        else stats.otherExamples[k]++;
      }
    }
    coinsLeftInGroup--;
    stats.coins++;

    if (stats.coins % 5_000_000 === 0) {
      const el = (Date.now() - t0) / 1000;
      console.log(
        `${stats.coins}/${totalCoins} (${((stats.coins / totalCoins) * 100).toFixed(1)}%)，` +
          `${(stats.coins / el).toFixed(0)} 条/秒，${el.toFixed(0)} 秒，` +
          `legacy 记录 ${writer.written.legacy}，taproot 记录 ${writer.written.taproot}`,
      );
    }
  }
  // 校验：读完总数后必须正好到文件尾（多一个字节都说明格式理解错了）
  r.fill();
  if (r.len - r.pos !== 0) {
    throw new Error(`文件尾部多出 ${r.len - r.pos} 字节，格式理解有误`);
  }
  writer.close();
  fs.closeSync(fd);

  const elapsed = (Date.now() - t0) / 1000;
  const summary = {
    ...stats,
    writtenLegacy: writer.written.legacy,
    writtenTaproot: writer.written.taproot,
    totalSupplyBTC: stats.totalSupplySats / 1e8,
    elapsedSeconds: +elapsed.toFixed(1),
    coinsPerSecond: Math.round(stats.coins / elapsed),
    baseBlockHash: baseHash,
    totalCoins,
    datPath,
    bucketDir,
  };
  fs.writeFileSync(
    path.join(bucketDir, 'parse-stats.json'),
    JSON.stringify(summary, null, 2) + '\n',
  );
  console.log(JSON.stringify(summary, null, 2));
}

main().catch((err) => {
  console.error(`解析失败：${err.message}`);
  process.exit(1);
});
