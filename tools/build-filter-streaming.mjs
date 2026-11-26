// 流式建正式过滤器：分桶文件 -> 精确名单 + 布隆过滤器 + manifest.json。
// 为什么不用 build-filter.js：它把整份 TSV 读成一个字符串再 split，又把
// 5700 万条目全放进两个 Map，内存要 10GB 以上，这台 8GB 机器跑不了。
// 这里按桶流式聚合（每桶约 90 万条目），输出文件格式与 build-filter.js
// 完全一致（同一个 BloomFilter 类、同一个精确名单记录格式），
// 等价性已在小夹具上逐字节比对过（见 tools/equivalence-check.mjs）。
// 用法：node tools/build-filter-streaming.mjs <分桶目录> <输出目录> [--block-height N]
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { BloomFilter } from '../src/bloom.mjs';
import { BUCKET_COUNT, KEY_LEN, readBucket, bucketFile } from './buckets.mjs';

function sha256File(filePath) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  const buf = Buffer.alloc(1 << 22);
  let n;
  do {
    n = fs.readSync(fd, buf, 0, buf.length, null);
    if (n > 0) h.update(buf.subarray(0, n));
  } while (n > 0);
  fs.closeSync(fd);
  return h.digest('hex');
}

async function main() {
  const [bucketDir, outDir, ...rest] = process.argv.slice(2);
  if (!bucketDir || !outDir) {
    console.error('用法：node tools/build-filter-streaming.mjs <分桶目录> <输出目录> [--block-height N]');
    process.exit(2);
  }
  let blockHeight = 0;
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === '--block-height' && rest[i + 1]) blockHeight = parseInt(rest[i + 1], 10) || 0;
  }
  const t0 = Date.now();
  fs.mkdirSync(outDir, { recursive: true });

  // ---- 第一阶段：逐桶聚合，写精确名单（桶按 key 首字节升序，拼起来全局有序）----
  const counts = { legacy: 0, taproot: 0 };
  const fds = {};
  for (const kind of ['legacy', 'taproot']) {
    const keyLen = KEY_LEN[kind];
    const recLen = keyLen + 8;
    const outPath = path.join(outDir, `${kind}.bin`);
    const fd = fs.openSync(outPath, 'w');
    fds[kind] = fd;
    for (let i = 0; i < BUCKET_COUNT; i++) {
      const map = readBucket(bucketDir, kind, i);
      const entries = [...map.values()].sort((a, b) => Buffer.compare(a.key, b.key));
      if (entries.length === 0) continue;
      const buf = Buffer.alloc(entries.length * recLen);
      entries.forEach((e, j) => {
        e.key.copy(buf, j * recLen);
        buf.writeBigUInt64LE(e.balance, j * recLen + keyLen);
      });
      fs.writeSync(fd, buf);
      counts[kind] += entries.length;
      if (i % 16 === 0) {
        console.log(`${kind} 桶 ${i}/64：累计 ${counts[kind]} 条，${((Date.now() - t0) / 1000).toFixed(0)} 秒`);
      }
    }
    fs.closeSync(fd);
  }
  const total = counts.legacy + counts.taproot;
  if (total === 0) throw new Error('没有可用条目，过滤器是空的');
  console.log(
    `精确名单写完：legacy ${counts.legacy} 条，taproot ${counts.taproot} 条，共 ${total} 条，` +
      `${((Date.now() - t0) / 1000).toFixed(0)} 秒`,
  );

  // ---- 第二阶段：流式读精确名单，建布隆过滤器 ----
  const bloom = BloomFilter.create(total, { blockHeight });
  for (const kind of ['legacy', 'taproot']) {
    const keyLen = KEY_LEN[kind];
    const recLen = keyLen + 8;
    const filePath = path.join(outDir, `${kind}.bin`);
    const size = fs.statSync(filePath).size;
    const fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(1 << 22);
    let done = 0;
    let lastLog = 0;
    let leftover = Buffer.alloc(0);
    let n;
    do {
      n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      const chunk = Buffer.concat([leftover, buf.subarray(0, n)]);
      const whole = Math.floor(chunk.length / recLen) * recLen;
      for (let off = 0; off < whole; off += recLen) {
        bloom.add(chunk.subarray(off, off + keyLen));
        done++;
      }
      leftover = chunk.subarray(whole);
      if (done - lastLog >= 10_000_000) {
        lastLog = done;
        console.log(`布隆：${kind} 已加 ${done}/${size / recLen} 条，${((Date.now() - t0) / 1000).toFixed(0)} 秒`);
      }
    } while (n > 0);
    fs.closeSync(fd);
    if (leftover.length !== 0) throw new Error(`${kind}.bin 尾部有不完整记录`);
    console.log(`布隆：${kind} ${done} 条加完`);
  }
  const filterPath = path.join(outDir, 'filter.bin');
  bloom.save(filterPath);

  // ---- manifest（与 build-filter.js 同形）----
  const manifest = {
    format: 'bitcoin-prospector-filter',
    version: 1,
    blockHeight,
    createdAt: new Date().toISOString(),
    legacyCount: counts.legacy,
    taprootCount: counts.taproot,
    totalEntries: total,
    bloomBits: bloom.m,
    bloomHashes: bloom.k,
    files: {
      'filter.bin': { bytes: fs.statSync(filterPath).size, sha256: sha256File(filterPath) },
      'legacy.bin': {
        bytes: fs.statSync(path.join(outDir, 'legacy.bin')).size,
        sha256: sha256File(path.join(outDir, 'legacy.bin')),
      },
      'taproot.bin': {
        bytes: fs.statSync(path.join(outDir, 'taproot.bin')).size,
        sha256: sha256File(path.join(outDir, 'taproot.bin')),
      },
    },
  };
  fs.writeFileSync(path.join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  const elapsed = (Date.now() - t0) / 1000;
  console.log(`过滤器已生成：${total} 条（legacy ${counts.legacy}，taproot ${counts.taproot}），布隆 ${bloom.m} 位，k=${bloom.k}`);
  console.log(`输出目录：${outDir}，用时 ${elapsed.toFixed(1)} 秒`);
  console.log(JSON.stringify(manifest, null, 2));
}

main().catch((err) => {
  console.error(`生成失败：${err.message}`);
  process.exit(1);
});
