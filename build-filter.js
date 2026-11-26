// 从地址清单生成 filter.bin + legacy.bin + taproot.bin + manifest.json。
// 用法：node build-filter.js <地址清单.tsv|csv> <输出目录> [--block-height N]
// 清单格式：地址<TAB或逗号>余额（聪）<类型，可选>，# 开头为注释行。
//   P2PKH / P2SH / P2WPKH 解回 20 字节 hash160，进 legacy.bin；
//   P2TR 解回 32 字节 x 坐标，进 taproot.bin。
//   同一个 key 出现多次时余额相加（P2PKH 和 P2WPKH 共用一个 hash160）。
//   布隆过滤器里放的是原始字节（hash160 或 x 坐标），不放地址字符串。
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { decodeAddress } from './src/keys.mjs';
import { BloomFilter } from './src/bloom.mjs';
import { ExactList } from './src/exact.mjs';

function sha256File(filePath) {
  return crypto
    .createHash('sha256')
    .update(fs.readFileSync(filePath))
    .digest('hex');
}

export async function buildFilter(inputPath, outDir, { blockHeight = 0 } = {}) {
  const text = fs.readFileSync(inputPath, 'utf8');
  const legacyMap = new Map(); // hex -> { key, balance: BigInt }
  const taprootMap = new Map();
  let rows = 0;
  let skipped = 0;
  const skippedExamples = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.includes('\t')
      ? line.split('\t')
      : line.split(',');
    if (parts.length < 2) {
      skipped++;
      if (skippedExamples.length < 5) skippedExamples.push(line);
      continue;
    }
    const addr = parts[0].trim();
    const balanceStr = parts[1].trim();
    if (!/^\d+$/.test(balanceStr)) {
      skipped++;
      if (skippedExamples.length < 5) skippedExamples.push(line);
      continue;
    }
    const balance = BigInt(balanceStr);
    const dec = decodeAddress(addr);
    if (!dec) {
      skipped++;
      if (skippedExamples.length < 5) skippedExamples.push(line);
      continue;
    }
    rows++;
    const map = dec.kind === 'legacy' ? legacyMap : taprootMap;
    const hex = dec.key.toString('hex');
    const prev = map.get(hex);
    if (prev) prev.balance += balance;
    else map.set(hex, { key: dec.key, balance });
  }

  const legacyEntries = [...legacyMap.values()];
  const taprootEntries = [...taprootMap.values()];
  const total = legacyEntries.length + taprootEntries.length;
  if (total === 0) throw new Error('清单里没有可用的地址，过滤器是空的');

  fs.mkdirSync(outDir, { recursive: true });
  const bloom = BloomFilter.create(total, { blockHeight });
  for (const e of legacyEntries) bloom.add(e.key);
  for (const e of taprootEntries) bloom.add(e.key);
  const filterPath = path.join(outDir, 'filter.bin');
  bloom.save(filterPath);

  const legacyPath = path.join(outDir, 'legacy.bin');
  const taprootPath = path.join(outDir, 'taproot.bin');
  const legacyInfo = await ExactList.build(legacyEntries, legacyPath, 20);
  const taprootInfo = await ExactList.build(taprootEntries, taprootPath, 32);

  const manifest = {
    format: 'bitcoin-prospector-filter',
    version: 1,
    blockHeight,
    createdAt: new Date().toISOString(),
    legacyCount: legacyInfo.count,
    taprootCount: taprootInfo.count,
    totalEntries: total,
    bloomBits: bloom.m,
    bloomHashes: bloom.k,
    files: {
      'filter.bin': {
        bytes: fs.statSync(filterPath).size,
        sha256: sha256File(filterPath),
      },
      'legacy.bin': {
        bytes: legacyInfo.bytes,
        sha256: sha256File(legacyPath),
      },
      'taproot.bin': {
        bytes: taprootInfo.bytes,
        sha256: sha256File(taprootPath),
      },
    },
  };
  fs.writeFileSync(
    path.join(outDir, 'manifest.json'),
    JSON.stringify(manifest, null, 2) + '\n',
  );
  return { ...manifest, rows, skipped, skippedExamples };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [input, outDir, ...rest] = process.argv.slice(2);
  if (!input || !outDir) {
    console.error('用法：node build-filter.js <地址清单.tsv|csv> <输出目录> [--block-height N]');
    process.exit(2);
  }
  let blockHeight = 0;
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === '--block-height' && rest[i + 1]) {
      blockHeight = parseInt(rest[i + 1], 10) || 0;
    }
  }
  try {
    const r = await buildFilter(input, outDir, { blockHeight });
    console.log(`读入 ${r.rows} 行，跳过 ${r.skipped} 行`);
    if (r.skippedExamples.length > 0) {
      console.log('跳过的例子：');
      for (const e of r.skippedExamples) console.log(`  ${e}`);
    }
    console.log(
      `过滤器已生成：${r.totalEntries} 条（legacy ${r.legacyCount}，taproot ${r.taprootCount}）` +
        `，布隆 ${r.bloomBits} 位，k=${r.bloomHashes}`,
    );
    console.log(`输出目录：${outDir}`);
  } catch (err) {
    console.error(`生成失败：${err.message}`);
    process.exit(1);
  }
}
