// 验证正式过滤器：已知有钱地址命中 + 余额核对 + 随机误报率。
// 用法：node tools/verify-filter.mjs <过滤器目录> [抽查清单.tsv]
// 抽查清单默认用 testdata/addresses-test.tsv（余额是夹具值，仅供参考，
// 正式快照里的余额以解析结果为准，报告里会同时列出两者）。
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { BloomFilter } from '../src/bloom.mjs';
import { ExactList } from '../src/exact.mjs';
import { decodeAddress } from '../src/keys.mjs';

async function main() {
  const [filterDir, checkList = 'testdata/addresses-test.tsv'] = process.argv.slice(2);
  if (!filterDir) {
    console.error('用法：node tools/verify-filter.mjs <过滤器目录> [抽查清单.tsv]');
    process.exit(2);
  }
  const manifest = JSON.parse(fs.readFileSync(path.join(filterDir, 'manifest.json'), 'utf8'));
  console.log(`过滤器：区块高度 ${manifest.blockHeight}，共 ${manifest.totalEntries} 条（legacy ${manifest.legacyCount}，taproot ${manifest.taprootCount}）`);

  const bloom = BloomFilter.load(path.join(filterDir, 'filter.bin'));
  const legacy = await ExactList.open(path.join(filterDir, 'legacy.bin'), 20);
  const taproot = await ExactList.open(path.join(filterDir, 'taproot.bin'), 32);
  console.log(`精确名单：legacy ${legacy.count} 条，taproot ${taproot.count} 条`);

  // ---- 已知地址抽查 ----
  // 清单第 4 列（可选）：expect=hit（默认）或 miss。
  // miss 用于两类地址：① 合成测试地址（私钥 0x02 的三个地址，从未真正有钱，
  // 自测里用的是合成小过滤器）；② 快照之后才有钱的真实地址
  //（如 bc1ptev…，2026 年 2 月快照里还没有它的 UTXO，11 月富豪榜上才有
  // 2000 BTC，建新版快照过滤器时应改回 hit）。
  const text = fs.readFileSync(checkList, 'utf8');
  let checked = 0;
  let failed = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.includes('\t') ? line.split('\t') : line.split(',');
    if (parts.length < 2) continue;
    const addr = parts[0].trim();
    const fixtureBalance = BigInt(parts[1].trim());
    const expect = (parts[3] || 'hit').trim().toLowerCase();
    const dec = decodeAddress(addr);
    if (!dec) {
      console.log(`  跳过（解不开）：${addr}`);
      continue;
    }
    const inBloom = bloom.has(dec.key);
    const exact = dec.kind === 'legacy' ? await legacy.lookup(dec.key) : await taproot.lookup(dec.key);
    checked++;
    const hit = inBloom && exact !== null;
    const ok = expect === 'miss' ? !hit : hit;
    const match = exact === fixtureBalance ? '与夹具一致' : `夹具 ${fixtureBalance}，实测 ${exact}`;
    console.log(
      `  ${ok ? '✓' : '✗ FAIL'} ${addr}：布隆 ${inBloom ? '命中' : '未命中'}，精确名单 ${exact === null ? '无' : exact + ' 聪'}（${match}；预期 ${expect === 'miss' ? '无（快照外/合成）' : '命中'}）`,
    );
    if (!ok) failed++;
  }
  console.log(`抽查：${checked} 个地址，${checked - failed} 个命中，${failed} 个失败`);

  // ---- 随机误报率 ----
  const N = 10000;
  let fp = 0;
  for (let i = 0; i < N; i++) {
    const key = crypto.randomBytes(20);
    if (bloom.has(key)) fp++;
  }
  console.log(`随机误报：${fp}/${N} = ${((fp / N) * 100).toFixed(3)}%（理论值 0.01%）`);

  await legacy.close();
  await taproot.close();
  if (failed > 0) {
    console.error('抽查有失败项');
    process.exit(1);
  }
  console.log('验证通过');
}

main().catch((err) => {
  console.error(`验证失败：${err.message}`);
  process.exit(1);
});
