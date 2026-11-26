// BitcoinProspector（快版）主程序：只汇总计数、写 found.txt、发命中邮件，
// 查钥匙的活全在 worker 里。程序不联网、不调任何 API、不上传任何东西，
// 唯一的对外动作是命中邮件（默认开 Gmail SMTP，没配好就不发）。
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { createMailerFromEnv } from './src/mailer.mjs';
import { createHitHandler } from './src/hitHandler.mjs';

const FILTER_DIR = process.env.FILTER_DIR || path.join(process.cwd(), 'filter');
const FOUND_FILE = process.env.FOUND_FILE || path.join(process.cwd(), 'found.txt');
const WORKERS = Math.max(1, parseInt(process.env.WORKERS || '2', 10));
const SPEED_LOG_SEC = parseInt(process.env.SPEED_LOG_SEC || '60', 10);
const HOST = process.env.HOSTNAME || os.hostname();

function parseCountArg() {
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--count' && args[i + 1]) {
      const v = parseInt(args[i + 1], 10);
      if (!Number.isNaN(v) && v > 0) return v;
    }
  }
  const envCount = parseInt(process.env.COUNT || '0', 10);
  return Number.isNaN(envCount) ? 0 : envCount;
}

function fmt(n) {
  return Number(n).toLocaleString('en-US');
}

export async function runProspector() {
  const maxCount = parseCountArg();
  for (const f of ['filter.bin', 'legacy.bin', 'taproot.bin']) {
    if (!fs.existsSync(path.join(FILTER_DIR, f))) {
      console.error(
        `[启动] 找不到 ${path.join(FILTER_DIR, f)}，先用 build-filter.js 生成过滤器再跑。`,
      );
      process.exit(1);
    }
  }
  let filterInfo = '';
  const manifestPath = path.join(FILTER_DIR, 'manifest.json');
  if (fs.existsSync(manifestPath)) {
    try {
      const m = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      filterInfo = `（${fmt(m.totalEntries)} 条，区块高度 ${m.blockHeight}）`;
    } catch {
      filterInfo = '';
    }
  }

  // 命中邮件：默认开；没配好只在启动时警告一行，继续挖矿。
  const mail = createMailerFromEnv();
  if (mail.status === 'enabled') {
    console.log(`[启动] 命中邮件通知：已开启（Gmail SMTP，收件 ${mail.to}）`);
  } else if (mail.status === 'unconfigured') {
    console.log(`[启动] 警告：${mail.warning}`);
  } else {
    console.log('[启动] 命中邮件通知：已关闭（HIT_MAIL_ENABLED=0）');
  }

  const hitHandler = createHitHandler({
    foundFile: FOUND_FILE,
    mailer: mail.mailer,
    host: HOST,
  });

  const stopBuffer = new SharedArrayBuffer(4);
  const stopFlag = new Int32Array(stopBuffer);
  const workers = [];
  let total = 0;
  let hits = 0;
  let lastTotal = 0;
  let lastTime = Date.now();
  const startedAt = Date.now();
  let countStopSent = false;
  let shutdownStarted = false;
  let exitedCount = 0;
  let finishDone = false;

  console.log(
    `[启动] worker ${WORKERS} 个，过滤器 ${FILTER_DIR} ${filterInfo}，` +
      `命中写 ${FOUND_FILE}${maxCount > 0 ? `，查满 ${fmt(maxCount)} 把后停` : ''}`,
  );

  const speedTimer = setInterval(() => {
    const now = Date.now();
    const perSec = Math.round(((total - lastTotal) / (now - lastTime)) * 1000);
    const rss = Math.round(process.memoryUsage().rss / 1024 / 1024);
    console.log(
      `[${new Date().toISOString()}] 速度 ${fmt(perSec)} 把/秒（本分钟）` +
        ` | 累计 ${fmt(total)} 把 | 命中 ${hits} | 主进程内存 ${rss} MB`,
    );
    lastTotal = total;
    lastTime = now;
  }, SPEED_LOG_SEC * 1000);

  function finish() {
    if (finishDone) return;
    finishDone = true;
    clearInterval(speedTimer);
    const secs = ((Date.now() - startedAt) / 1000).toFixed(1);
    const avg = Math.round(total / Math.max((Date.now() - startedAt) / 1000, 0.001));
    console.log(
      `结束：共查 ${fmt(total)} 把，用时 ${secs} 秒，平均 ${fmt(avg)} 把/秒，命中 ${hits} 次`,
    );
    process.exit(0);
  }

  function shutdown() {
    if (shutdownStarted) return;
    shutdownStarted = true;
    clearInterval(speedTimer);
    Atomics.store(stopFlag, 0, 1);
    for (const w of workers) w.postMessage({ cmd: 'stop' });
    for (const w of workers) w.terminate();
    setTimeout(finish, 3000); // 兜底：worker 3 秒内没退出也直接结束
  }

  process.on('SIGINT', () => shutdown());
  process.on('SIGTERM', () => shutdown());

  const workerUrl = new URL('./src/worker.mjs', import.meta.url);
  for (let i = 0; i < WORKERS; i++) {
    const w = new Worker(workerUrl, {
      workerData: { filterDir: FILTER_DIR, maxKeys: 0, stopBuffer },
    });
    w.on('message', (msg) => {
      if (msg.type === 'count') {
        total += msg.n;
        if (maxCount > 0 && total >= maxCount && !countStopSent) {
          countStopSent = true;
          Atomics.store(stopFlag, 0, 1);
          for (const x of workers) x.postMessage({ cmd: 'stop' });
        }
      } else if (msg.type === 'hit') {
        hits += hitHandler.handleHit(msg);
      }
    });
    w.on('error', (err) => {
      console.error(`[worker] 出错：${err.message}`);
    });
    w.once('exit', () => {
      exitedCount++;
      if (exitedCount >= workers.length) finish();
    });
    workers.push(w);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runProspector().catch((err) => {
    console.error(`[启动] 失败：${err.message}`);
    process.exit(1);
  });
}
