// 一把私钥的完整检查流程（worker 和自测共用）：
//   随机私钥 -> 压缩公钥 -> hash160（一次查覆盖 P2PKH + P2WPKH）
//   -> TapTweak -> tweaked x 坐标 -> 布隆过滤器查原始字节
//   -> 命中再去精确名单二分确认，确认了才算命中。
// 热循环里不编地址字符串；只有确认命中后才编成人看的地址。
// 每条命中带一个 spendKey：能花这个地址的私钥。
//   P2PKH / P2WPKH 行里是原始私钥；P2TR 行里是 tweaked 之后的钥匙
//  （原始私钥花不了 P2TR 地址），见 keys.mjs 的 getTaprootSpendKey。
import {
  deriveRaw,
  p2pkhAddress,
  p2trAddress,
  getTaprootSpendKey,
} from './keys.mjs';

export function createChecker({ bloom, legacy, taproot }) {
  // 返回命中数组（可能为空）。
  // 每项：{ type, address, balance: BigInt, spendKey: hex }。
  // type 为 'P2PKH/P2WPKH' 时 balance 是该 hash160 下所有地址的合计余额，
  // address 写 P2PKH 形式；拿到私钥后 P2PKH 和 P2WPKH 两个地址都要查。
  async function checkPrivateKey(priv) {
    let raw;
    try {
      raw = deriveRaw(priv);
    } catch {
      return []; // 私钥无效（几乎不可能），跳过
    }
    const hits = [];
    if (bloom.has(raw.hash160)) {
      const balance = await legacy.lookup(raw.hash160);
      if (balance !== null) {
        hits.push({
          type: 'P2PKH/P2WPKH',
          address: p2pkhAddress(raw.hash160),
          balance,
          spendKey: priv.toString('hex'),
        });
      }
    }
    if (bloom.has(raw.taprootXOnly)) {
      const balance = await taproot.lookup(raw.taprootXOnly);
      if (balance !== null) {
        hits.push({
          type: 'P2TR',
          address: p2trAddress(raw.taprootXOnly),
          balance,
          spendKey: getTaprootSpendKey(priv).toString('hex'),
        });
      }
    }
    return hits;
  }

  return { checkPrivateKey };
}
