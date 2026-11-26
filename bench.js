// 本机测速：单核每秒多少把、双 worker 每秒多少把、布隆每秒查多少次。
// 用法：node bench.js [FILTER_DIR 里的过滤器]，没过滤器就用 20 万条随机条目
// 建一个临时过滤器测。供上服务器后对照。
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { BloomFilter } from './src/bloom.mjs';
import { ExactList } from './src/exact.mjs';
import { createChecker } from './src/check.mjs';
import { randomPrivateKey } from './src/keys.mjs';

const FILTER_DIR = process.env.FILTER_DIR || path.join(process.cwd(), 'filter');
const SINGLE_SECONDS = parseFloat(process.env.BENCH_SINGLE_SECONDS || '5');
const MULTI_SECONDS = parseFloat(process.env.BENCH_MULTI_SECONDS || '10');

async function ensureFilter() {
  if (fs.existsSync(path.join(FILTER_DIR, 'filter.bin'))) return FILTER_DIR;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'btc-bench-filter-'));
  console.log(`没有现成过滤器，在 ${tmp} 建一个 20 万条的临时过滤器测速…`);
  const legacy = [];
  const taproot = [];
  for (let i = 0; i < 100000; i++) {
    legacy.push({ key: crypto.randomBytes(20), balance: 1000n });
    taproot.push({ key: crypto.randomBytes(32), balance: 1000n });
  }
  const bloom = BloomFilter.create(legacy.length + taproot.length, { blockHeight: 0 });
  for (const e of legacy) bloom.add(e.key);
  for (const e of taproot) bloom.add(e.key);
  bloom.save(path.join(tmp, 'filter.bin'));
  await ExactList.build(legacy, path.join(tmp, 'legacy.bin'), 20);
  await ExactList.build(taproot, path.join(tmp, 'taproot.bin'), 32);
  return tmp;
}

async function loadChecker(dir) {
  const bloom = BloomFilter.load(path.join(dir, 'filter.bin'));
  const legacy = await ExactList.open(path.join(dir, 'legacy.bin'), 20);
  const taproot = await ExactList.open(path.join(dir, 'taproot.bin'), 32);
  return {
    bloom,
    checker: createChecker({ bloom, legacy, taproot }),
    close: async () => {
      await legacy.close();
      await taproot.close();
    },
  };
}

async function benchSingle(dir, seconds) {
  const { checker, close } = await loadChecker(dir);
  const end = Date.now() + seconds * 1000;
  let n = 0;
  while (Date.now() < end) {
    await checker.checkPrivateKey(randomPrivateKey());
    n++;
  }
  await close();
  return n / seconds;
}

async function benchMulti(dir, seconds, workers) {
  const stopBuffer = new SharedArrayBuffer(4);
  const stopFlag = new Int32Array(stopBuffer);
  let total = 0;
  const list = [];
  for (let i = 0; i < workers; i++) {
    const w = new Worker(new URL('./src/worker.mjs', import.meta.url), {
      workerData: { filterDir: dir, maxKeys: 0, stopBuffer, batchSize: 2000 },
    });
    w.on('message', (msg) => {
      if (msg.type === 'count') total += msg.n;
    });
    list.push(w);
  }
  await new Promise((r) => setTimeout(r, seconds * 1000));
  Atomics.store(stopFlag, 0, 1);
  for (const w of list) {
    w.postMessage({ cmd: 'stop' });
    w.terminate();
  }
  await new Promise((r) => setTimeout(r, 500));
  return total / seconds;
}

function benchBloom(bloom, seconds = 2) {
  const end = Date.now() + seconds * 1000;
  let n = 0;
  while (Date.now() < end) {
    bloom.has(crypto.randomBytes(20));
    n++;
  }
  return n / seconds;
}

const dir = await ensureFilter();
const { bloom, close } = await loadChecker(dir);
const bloomRate = benchBloom(bloom);
await close();
console.log(`Node ${process.version}，CPU ${os.cpus().length} 核，过滤器条目 ${bloom.n} 条`);
console.log(`布隆查：${Math.round(bloomRate).toLocaleString('en-US')} 次/秒`);
const single = await benchSingle(dir, SINGLE_SECONDS);
console.log(`单核全流程：${Math.round(single).toLocaleString('en-US')} 把/秒`);
const multi = await benchMulti(dir, MULTI_SECONDS, 2);
console.log(`双 worker 全流程：${Math.round(multi).toLocaleString('en-US')} 把/秒`);
console.log(
  `（全流程 = 随机私钥 + 压缩公钥 + hash160 + TapTweak + P2TR + 两次布隆查；` +
    `确认命中时另有精确名单二分查，平时几乎不触发）`,
);
