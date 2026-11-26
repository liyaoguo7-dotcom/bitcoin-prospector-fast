// 自测：全部通过才算完工。用法：npm test
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import nodemailer from 'nodemailer';

import {
  deriveRaw,
  p2pkhAddress,
  p2wpkhAddress,
  p2trAddress,
  decodeAddress,
  randomPrivateKey,
  tapTweak,
  SECP256K1_N,
} from './src/keys.mjs';
import { BloomFilter } from './src/bloom.mjs';
import { ExactList } from './src/exact.mjs';
import { createChecker } from './src/check.mjs';
import { buildFilter } from './build-filter.js';
import { createMailerFromEnv, createMailerForTest } from './src/mailer.mjs';
import { createHitHandler } from './src/hitHandler.mjs';

import * as bitcoin from 'bitcoinjs-lib';
import { ECPairFactory } from 'ecpair';
import * as ecc from 'tiny-secp256k1';
bitcoin.initEccLib(ecc);
const ECPair = ECPairFactory(ecc);

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const results = [];

async function test(name, fn) {
  try {
    await fn();
    results.push({ name, ok: true });
    console.log(`✓ ${name}`);
  } catch (err) {
    results.push({ name, ok: false, error: err.message });
    console.log(`✗ ${name}: ${err.message}`);
  }
}

// ---- 准备：用夹具清单建测试过滤器 -----------------------------------------
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'btc-prospector-test-'));
const filterDir = path.join(tmp, 'filter');
await buildFilter(
  path.join(ROOT, 'testdata', 'addresses-test.tsv'),
  filterDir,
  { blockHeight: 0 },
);
const bloom = BloomFilter.load(path.join(filterDir, 'filter.bin'));
const legacy = await ExactList.open(path.join(filterDir, 'legacy.bin'), 20);
const taproot = await ExactList.open(path.join(filterDir, 'taproot.bin'), 32);
const checker = createChecker({ bloom, legacy, taproot });

// 夹具里的期望值：按解出的 key 分组、余额相加（P2PKH 和 P2WPKH 共用一个 hash160）。
function parseFixture() {
  const map = new Map();
  const text = fs.readFileSync(
    path.join(ROOT, 'testdata', 'addresses-test.tsv'),
    'utf8',
  );
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const [addr, bal] = t.split('\t');
    const dec = decodeAddress(addr);
    const hex = dec.key.toString('hex');
    const prev = map.get(hex);
    if (prev) prev.balance += BigInt(bal);
    else map.set(hex, { kind: dec.kind, balance: BigInt(bal) });
  }
  return map;
}
const expected = parseFixture();

// ---- 1. 地址算得对不对 ------------------------------------------------------
await test('已知私钥 0x01：P2PKH / P2WPKH 是公开标准向量', () => {
  const priv = Buffer.alloc(32);
  priv[31] = 1;
  const raw = deriveRaw(priv);
  assert.equal(
    p2pkhAddress(raw.hash160),
    '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH',
  );
  assert.equal(
    p2wpkhAddress(raw.hash160),
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
  );
});

await test('100 个随机私钥：三种地址与 bitcoinjs-lib 全对（含 P2TR）', () => {
  for (let i = 0; i < 100; i++) {
    const priv = randomPrivateKey();
    const raw = deriveRaw(priv);
    const kp = ECPair.fromPrivateKey(priv);
    const pub = Buffer.from(kp.publicKey);
    assert.equal(
      p2pkhAddress(raw.hash160),
      bitcoin.payments.p2pkh({ pubkey: pub }).address,
    );
    assert.equal(
      p2wpkhAddress(raw.hash160),
      bitcoin.payments.p2wpkh({ pubkey: pub }).address,
    );
    assert.equal(
      p2trAddress(raw.taprootXOnly),
      bitcoin.payments.p2tr({ internalPubkey: pub.subarray(1, 33) }).address,
    );
  }
});

// ---- 2. 过滤器 --------------------------------------------------------------
await test('过滤器：夹具地址全部命中，余额对得上', async () => {
  for (const [hex, exp] of expected.entries()) {
    const key = Buffer.from(hex, 'hex');
    assert.equal(bloom.has(key), true, `布隆应命中 ${hex}`);
    const list = exp.kind === 'legacy' ? legacy : taproot;
    const bal = await list.lookup(key);
    assert.equal(bal, exp.balance, `余额不对 ${hex}`);
  }
});

await test('过滤器文件：保存、加载、SHA256 校验、篡改能发现', () => {
  const loaded = BloomFilter.load(path.join(filterDir, 'filter.bin'));
  assert.equal(loaded.m, bloom.m);
  assert.equal(loaded.k, bloom.k);
  assert.equal(loaded.n, bloom.n);
  const bad = Buffer.from(fs.readFileSync(path.join(filterDir, 'filter.bin')));
  bad[bad.length - 1] ^= 0xff;
  const badPath = path.join(tmp, 'filter-bad.bin');
  fs.writeFileSync(badPath, bad);
  assert.throws(() => BloomFilter.load(badPath), /SHA256/);
});

await test('10000 个随机 hash160，误报小于 1%', () => {
  let fp = 0;
  for (let i = 0; i < 10000; i++) {
    if (bloom.has(crypto.randomBytes(20))) fp++;
  }
  console.log(`  （实测误报 ${fp}/10000）`);
  // 注意：测试过滤器只有 120 位，double hashing 的 14 个位置是等差数列，
  // 在这么小的 m 下相关性会把误报抬到 0.3% 左右；正式过滤器 m 约 11 亿位，
  // 误报会回到理论值 0.01% 附近。这里只要求小于 1%。
  assert.ok(fp < 100, `误报 ${fp} 个，超过 1%`);
});

// ---- 3. 端到端 ---------------------------------------------------------------
await test('端到端：私钥 0x02 走完整流程，found.txt 里有对应行', async () => {
  const priv = Buffer.alloc(32);
  priv[31] = 2;
  const privHex = priv.toString('hex');
  const hits = await checker.checkPrivateKey(priv);
  assert.equal(hits.length, 2);
  const foundFile = path.join(tmp, 'found-e2e.txt');
  const handler = createHitHandler({ foundFile, mailer: null, host: 'selftest' });
  handler.handleHit({ privkey: privHex, hits });
  const text = fs.readFileSync(foundFile, 'utf8');
  const raw = deriveRaw(priv);
  assert.ok(text.includes(`address=${p2pkhAddress(raw.hash160)}`));
  assert.ok(text.includes(`address=${p2trAddress(raw.taprootXOnly)}`));
  assert.ok(text.includes('balance=300000'));
  // legacy 行里的私钥是原始私钥；P2TR 行里的私钥是 tweaked 之后能花的钥匙。
  assert.ok(text.includes(`privkey=${privHex}`));
  const t = tapTweak(raw.pub.subarray(1, 33));
  const expectedSpend = (
    (2n + BigInt(`0x${t.toString('hex')}`)) % SECP256K1_N
  )
    .toString(16)
    .padStart(64, '0');
  assert.ok(text.includes(`privkey=${expectedSpend}`));
});

// ---- 4. 命中邮件 ---------------------------------------------------------------
function makeStubTransport(fail = false) {
  const sent = [];
  const transport = {
    name: 'stub',
    version: '1.0.0',
    send(mail, callback) {
      if (fail) return callback(new Error('SMTP 连不上（自测模拟）'));
      sent.push(mail);
      callback(null, { messageId: 'stub-1', response: '250 OK' });
    },
  };
  return { transport, sent };
}

await test('邮件默认开：没配用户名/密码时只警告、不发', () => {
  const r = createMailerFromEnv({});
  assert.equal(r.status, 'unconfigured');
  assert.ok(r.warning.includes('HIT_MAIL_USER'));
  assert.equal(r.mailer, null);
});

await test('邮件：HIT_MAIL_ENABLED=0 时明确关闭', () => {
  const r = createMailerFromEnv({ HIT_MAIL_ENABLED: '0' });
  assert.equal(r.status, 'disabled');
  assert.equal(r.mailer, null);
});

await test('邮件：配好用户名/密码，不设 ENABLED 也默认开', () => {
  const r = createMailerFromEnv({
    HIT_MAIL_USER: 'liyaoguo7@gmail.com',
    HIT_MAIL_PASS: 'test-only-fake-password-not-real',
  });
  assert.equal(r.status, 'enabled');
  assert.ok(r.mailer);
  assert.equal(r.to, 'liyaoguo7@gmail.com');
});

await test('邮件：命中恰好发一封，无附件，正文无私钥、有 found.txt 提示', async () => {
  const { transport, sent } = makeStubTransport();
  const transporter = nodemailer.createTransport(transport);
  const mailer = createMailerForTest(
    transporter,
    'liyaoguo7@gmail.com',
    'liyaoguo7@gmail.com',
  );
  const foundFile = path.join(tmp, 'found-mail.txt');
  const handler = createHitHandler({ foundFile, mailer, host: 'selftest' });
  const priv = Buffer.alloc(32);
  priv[31] = 2;
  const privHex = priv.toString('hex');
  const hits = await checker.checkPrivateKey(priv);
  const event = { privkey: privHex, hits };
  handler.handleHit(event);
  handler.handleHit(event); // 同一把命中喂两次，邮件仍只发一封
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(sent.length, 1);
  const mail = sent[0];
  assert.equal(mail.data.subject, 'BitcoinProspector 命中');
  assert.ok(mail.data.text.includes('1cMh228HTCiwS8ZsaakH8A8wze1JR5ZsP'));
  assert.ok(mail.data.text.includes('300000'));
  assert.ok(mail.data.text.includes('found.txt'));
  assert.ok(
    !mail.data.text.includes(privHex),
    '正文里出现了私钥，绝不允许',
  );
  assert.ok(
    !mail.data.attachments || mail.data.attachments.length === 0,
    '邮件不应带任何附件',
  );
  assert.ok(fs.readFileSync(foundFile, 'utf8').includes(`privkey=${privHex}`));
});

await test('邮件：没命中一次都不发', async () => {
  const { transport, sent } = makeStubTransport();
  const transporter = nodemailer.createTransport(transport);
  const mailer = createMailerForTest(transporter, 'a@x', 'b@x');
  const handler = createHitHandler({
    foundFile: path.join(tmp, 'found-none.txt'),
    mailer,
    host: 'selftest',
  });
  let hitEvents = 0;
  for (let i = 0; i < 50; i++) {
    const hits = await checker.checkPrivateKey(randomPrivateKey());
    if (hits.length > 0) {
      hitEvents++;
      handler.handleHit({ privkey: 'x', hits });
    }
  }
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(hitEvents, 0);
  assert.equal(sent.length, 0);
});

await test('邮件：发信失败只返回 false，不抛错、不崩', async () => {
  const { transport } = makeStubTransport(true);
  const transporter = nodemailer.createTransport(transport);
  const mailer = createMailerForTest(transporter, 'a@x', 'b@x');
  const ok = await mailer.sendHit({
    time: new Date().toISOString(),
    host: 'selftest',
    hits: [{ type: 'P2TR', address: 'bc1pXXXX', balance: 1n }],
  });
  assert.equal(ok, false);
});

// ---- 5. 真跑 ------------------------------------------------------------------
// 按任务要求先跑 --count 200（只验证能正常结束、汇总里有速度）；
// 再跑 --count 2000 + 每秒打速度日志，验证周期速度日志能正常打印。
async function runProspectorCount(count, speedLogSec) {
  const foundRun = path.join(tmp, `found-run-${count}.txt`);
  const child = spawn('node', ['prospector.js', '--count', String(count)], {
    cwd: ROOT,
    env: {
      ...process.env,
      FILTER_DIR: filterDir,
      FOUND_FILE: foundRun,
      SPEED_LOG_SEC: String(speedLogSec),
      HIT_MAIL_ENABLED: '0',
      WORKERS: '2',
    },
  });
  let out = '';
  child.stdout.on('data', (d) => {
    out += d;
  });
  child.stderr.on('data', (d) => {
    out += d;
  });
  const code = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`真跑 --count ${count} 超时 120 秒，输出尾部：${out.slice(-500)}`));
    }, 120000);
    child.on('exit', (c) => {
      clearTimeout(timer);
      resolve(c);
    });
    child.on('error', reject);
  });
  return { code, out };
}

await test('--count 200 真跑：正常结束，汇总里有速度', async () => {
  const { code, out } = await runProspectorCount(200, 60);
  assert.equal(code, 0, `退出码 ${code}，输出尾部：${out.slice(-500)}`);
  const m = out.match(/共查 ([\d,]+) 把/);
  assert.ok(m, '没看到结束汇总');
  assert.ok(
    parseInt(m[1].replace(/,/g, ''), 10) >= 200,
    `总数 ${m[1]} 小于 200`,
  );
  assert.ok(out.includes('把/秒'), '汇总里没看到把/秒');
  assert.ok(!out.includes('[命中]'), '不该有命中');
});

await test('--count 2000 真跑：每秒速度日志正常打印', async () => {
  const { code, out } = await runProspectorCount(2000, 1);
  assert.equal(code, 0, `退出码 ${code}，输出尾部：${out.slice(-500)}`);
  assert.ok(out.includes('速度'), '没看到速度日志');
  assert.ok(out.includes('把/秒'), '没看到把/秒');
  const m = out.match(/共查 ([\d,]+) 把/);
  assert.ok(m, '没看到结束汇总');
  assert.ok(
    parseInt(m[1].replace(/,/g, ''), 10) >= 2000,
    `总数 ${m[1]} 小于 2000`,
  );
  assert.ok(!out.includes('[命中]'), '不该有命中');
});

// ---- 收尾 ----------------------------------------------------------------------
await legacy.close();
await taproot.close();
const failed = results.filter((r) => !r.ok);
console.log(
  `\n自测 ${results.length - failed.length}/${results.length} 通过` +
    (failed.length > 0 ? `，临时目录留着查问题：${tmp}` : ''),
);
if (failed.length === 0) fs.rmSync(tmp, { recursive: true, force: true });
process.exit(failed.length === 0 ? 0 : 1);
