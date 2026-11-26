// 小工具：把地址清单 TSV 按 build-filter.js 的同一规则解码后写入分桶文件，
// 只用于等价性测试（证明流式建造与 build-filter.js 输出逐字节一致）。
// 用法：node tools/tsv-to-buckets.mjs <清单.tsv> <分桶目录>
import fs from 'node:fs';
import { decodeAddress } from '../src/keys.mjs';
import { BucketWriter } from './buckets.mjs';

const [input, dir] = process.argv.slice(2);
if (!input || !dir) {
  console.error('用法：node tools/tsv-to-buckets.mjs <清单.tsv> <分桶目录>');
  process.exit(2);
}
const text = fs.readFileSync(input, 'utf8');
const writer = new BucketWriter(dir);
let rows = 0;
let skipped = 0;
for (const rawLine of text.split(/\r?\n/)) {
  const line = rawLine.trim();
  if (!line || line.startsWith('#')) continue;
  const parts = line.includes('\t') ? line.split('\t') : line.split(',');
  if (parts.length < 2 || !/^\d+$/.test(parts[1].trim())) {
    skipped++;
    continue;
  }
  const dec = decodeAddress(parts[0].trim());
  if (!dec) {
    skipped++;
    continue;
  }
  writer.write(dec.kind, dec.key, BigInt(parts[1].trim()));
  rows++;
}
writer.close();
console.log(`读入 ${rows} 行，跳过 ${skipped} 行，分桶目录：${dir}`);
