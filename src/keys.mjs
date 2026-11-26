// 私钥 / 公钥 / 地址：全部用 @noble/curves + Node 内置 crypto，不用 bitcoinjs-lib。
// 热循环里只算原始字节（hash160、taproot x 坐标），不编地址字符串；
// 地址字符串只在命中确认后才编。
import crypto from 'node:crypto';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { bech32, bech32m } from 'bech32';

const Point = secp256k1.Point;
export const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

const TAP_TAG = crypto.createHash('sha256').update('TapTweak').digest();

// ---- 随机私钥 ------------------------------------------------------------
export function randomPrivateKey() {
  // 几乎不可能撞上 0 或 >= n；撞上时 getPublicKey 会抛错，由调用方跳过。
  for (;;) {
    const priv = crypto.randomBytes(32);
    if (!priv.equals(Buffer.alloc(32))) return priv;
  }
}

// ---- 公钥 / 哈希 ----------------------------------------------------------
export function getCompressedPubkey(priv) {
  return Buffer.from(secp256k1.getPublicKey(priv, true)); // 33 字节压缩公钥
}

export function hash160(data) {
  return crypto
    .createHash('ripemd160')
    .update(crypto.createHash('sha256').update(data).digest())
    .digest();
}

// BIP341 TapTweak tagged hash：SHA256(tag || tag || x)，tag = SHA256("TapTweak")
export function tapTweak(xOnly32) {
  return crypto
    .createHash('sha256')
    .update(TAP_TAG)
    .update(TAP_TAG)
    .update(xOnly32)
    .digest();
}

// P2TR 的 tweaked 公钥 x 坐标（32 字节）：Q = P + t*G，t = TapTweak(x(P))
// BIP341 规定内钥必须取偶 Y：奇 Y 时先取反（x 坐标不变，t 不变）。
export function getTaprootXOnly(compressedPubkey) {
  let P = Point.fromBytes(compressedPubkey);
  if (!P.hasEvenY()) P = P.negate();
  const t = tapTweak(compressedPubkey.subarray(1, 33));
  const tG = Point.fromBytes(secp256k1.getPublicKey(t, true));
  return Buffer.from(P.add(tG).toBytes(true).subarray(1, 33));
}

// 能花这把 P2TR 地址的私钥（tweaked key）：偶 Y 时 (d+t)，奇 Y 时 (n-d+t)。
// 注意：不是原始随机私钥，原始私钥花不了 P2TR 地址。
export function getTaprootSpendKey(priv) {
  const pub = getCompressedPubkey(priv);
  let d = BigInt(`0x${priv.toString('hex')}`);
  if (!Point.fromBytes(pub).hasEvenY()) d = (SECP256K1_N - d) % SECP256K1_N;
  const t = tapTweak(pub.subarray(1, 33));
  const dt = (d + BigInt(`0x${t.toString('hex')}`)) % SECP256K1_N;
  return Buffer.from(dt.toString(16).padStart(64, '0'), 'hex');
}

// 一把私钥的全部原始材料（热循环只用到这些字节）
export function deriveRaw(priv) {
  const pub = getCompressedPubkey(priv);
  return {
    priv,
    pub,
    hash160: hash160(pub), // P2PKH 和 P2WPKH 共用这一个 hash160
    taprootXOnly: getTaprootXOnly(pub),
  };
}

// ---- base58 / base58check（自己写，不另引依赖）----------------------------
const B58_ALPHABET =
  '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58Encode(buf) {
  let n = 0n;
  for (const b of buf) n = (n << 8n) | BigInt(b);
  let out = '';
  while (n > 0n) {
    out = B58_ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of buf) {
    if (b === 0) out = '1' + out;
    else break;
  }
  return out || '1';
}

export function base58Decode(str) {
  let n = 0n;
  for (const ch of str) {
    const i = B58_ALPHABET.indexOf(ch);
    if (i < 0) throw new Error(`base58 非法字符: ${ch}`);
    n = n * 58n + BigInt(i);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  const body = hex === '00' ? Buffer.alloc(0) : Buffer.from(hex, 'hex');
  let leading = 0;
  for (const ch of str) {
    if (ch === '1') leading++;
    else break;
  }
  return Buffer.concat([Buffer.alloc(leading), body]);
}

export function base58checkEncode(versionByte, payload20) {
  const body = Buffer.concat([Buffer.from([versionByte]), payload20]);
  const sum = crypto
    .createHash('sha256')
    .update(crypto.createHash('sha256').update(body).digest())
    .digest()
    .subarray(0, 4);
  return base58Encode(Buffer.concat([body, sum]));
}

export function base58checkDecode(str) {
  const raw = base58Decode(str);
  if (raw.length < 5) throw new Error('base58check 太短');
  const body = raw.subarray(0, -4);
  const sum = raw.subarray(-4);
  const expect = crypto
    .createHash('sha256')
    .update(crypto.createHash('sha256').update(body).digest())
    .digest()
    .subarray(0, 4);
  if (!sum.equals(expect)) throw new Error('base58check 校验和不对');
  return { version: body[0], payload: Buffer.from(body.subarray(1)) };
}

// ---- 地址编码（只在命中后调用）--------------------------------------------
export function p2pkhAddress(hash160_20) {
  return base58checkEncode(0x00, hash160_20);
}

export function p2wpkhAddress(hash160_20) {
  return bech32.encode('bc', [0, ...bech32.toWords(hash160_20)]);
}

export function p2trAddress(xOnly32) {
  return bech32m.encode('bc', [1, ...bech32m.toWords(xOnly32)]);
}

export function addressFor(type, keyBytes) {
  if (type === 'P2PKH') return p2pkhAddress(keyBytes);
  if (type === 'P2WPKH') return p2wpkhAddress(keyBytes);
  if (type === 'P2TR') return p2trAddress(keyBytes);
  throw new Error(`未知地址类型: ${type}`);
}

// ---- 地址解码（build-filter 用）-------------------------------------------
// 返回 { addrType: 'p2pkh'|'p2sh'|'p2wpkh'|'p2tr', kind: 'legacy'|'taproot', key: Buffer }
// 解不开返回 null。
export function decodeAddress(addr) {
  const s = String(addr).trim();
  try {
    if (s.startsWith('1') || s.startsWith('3')) {
      const { version, payload } = base58checkDecode(s);
      if (payload.length !== 20) return null;
      if (version === 0x00) return { addrType: 'p2pkh', kind: 'legacy', key: payload };
      if (version === 0x05) return { addrType: 'p2sh', kind: 'legacy', key: payload };
      return null;
    }
    if (s.toLowerCase().startsWith('bc1')) {
      const isTaproot = s[3] === 'p';
      const dec = isTaproot ? bech32m.decode(s) : bech32.decode(s);
      if (dec.prefix !== 'bc') return null;
      const version = dec.words[0];
      const program = Buffer.from(
        (isTaproot ? bech32m : bech32).fromWords(dec.words.slice(1)),
      );
      if (version === 0 && program.length === 20)
        return { addrType: 'p2wpkh', kind: 'legacy', key: program };
      if (version === 1 && program.length === 32)
        return { addrType: 'p2tr', kind: 'taproot', key: program };
      return null;
    }
  } catch {
    return null;
  }
  return null;
}
