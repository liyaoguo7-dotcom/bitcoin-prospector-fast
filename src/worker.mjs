// 挖矿 worker（prospector.js 和 bench.js 共用）。
// workerData: { filterDir, maxKeys（0 = 无限）, stopBuffer（SharedArrayBuffer）, batchSize }
// 每批查完向主线程报一次数；确认命中立即上报（主线程写 found.txt、发邮件）。
import { parentPort, workerData } from 'node:worker_threads';
import path from 'node:path';
import { BloomFilter } from './bloom.mjs';
import { ExactList } from './exact.mjs';
import { createChecker } from './check.mjs';
import { randomPrivateKey } from './keys.mjs';

const { filterDir, maxKeys = 0, stopBuffer, batchSize = 1000 } = workerData;
const stopFlag = new Int32Array(stopBuffer);
let stopped = false;
parentPort.on('message', (msg) => {
  if (msg && msg.cmd === 'stop') stopped = true;
});

const bloom = BloomFilter.load(path.join(filterDir, 'filter.bin'));
const legacy = await ExactList.open(path.join(filterDir, 'legacy.bin'), 20);
const taproot = await ExactList.open(path.join(filterDir, 'taproot.bin'), 32);
const checker = createChecker({ bloom, legacy, taproot });

let checked = 0;
while (!stopped && (maxKeys === 0 || checked < maxKeys)) {
  const n = maxKeys === 0 ? batchSize : Math.min(batchSize, maxKeys - checked);
  for (let i = 0; i < n; i++) {
    const priv = randomPrivateKey();
    const hits = await checker.checkPrivateKey(priv);
    if (hits.length > 0) {
      parentPort.postMessage({
        type: 'hit',
        privkey: priv.toString('hex'),
        hits: hits.map((h) => ({ ...h, balance: h.balance.toString() })),
      });
    }
  }
  checked += n;
  parentPort.postMessage({ type: 'count', n });
  if (Atomics.load(stopFlag, 0) === 1) break;
}

await legacy.close();
await taproot.close();
parentPort.postMessage({ type: 'done', checked });
// parentPort 不关，worker 线程不会自己退出（端口一直占着事件循环），
// 主线程会永远等不到 exit。先发完 done 再关，消息不会丢。
parentPort.close();
