// 命中处理（主线程专用，worker 只上报，写文件和发邮件都在主线程做）：
//   往 found.txt 追加一行（每条确认命中一行），日志打一行，
//   每把私钥的命中只发一封邮件（按原始私钥去重），发信是异步的、不等结果，
//   不卡挖矿循环；发信失败只记一行日志，不崩程序。
// 邮件里没有私钥、没有附件；私钥只留在服务器本地的 found.txt 里。
// 注意：发给 mailer 的只有 type / address / balance，
// 私钥（spendKey）绝不传给 mailer。
import fs from 'node:fs';

export function createHitHandler({ foundFile, mailer, host, log = console.log }) {
  const mailed = new Set(); // 已发过邮件的原始私钥 hex

  // event: { privkey: 原始私钥 hex（只用于去重）, hits: [{ type, address, balance, spendKey }] }
  function handleHit(event) {
    const time = new Date().toISOString();
    for (const h of event.hits) {
      const line =
        `${time} host=${host} type=${h.type} address=${h.address} ` +
        `balance=${h.balance} privkey=${h.spendKey}`;
      fs.appendFileSync(foundFile, line + '\n');
      log(`[命中] ${line}`);
    }
    if (mailer && !mailed.has(event.privkey)) {
      mailed.add(event.privkey);
      const safeHits = event.hits.map((h) => ({
        type: h.type,
        address: h.address,
        balance: h.balance,
      }));
      mailer
        .sendHit({ time, host, hits: safeHits })
        .then((ok) => {
          if (ok) log(`[邮件] 命中邮件已发给 ${mailer.to}`);
        })
        .catch((err) => {
          log(`[邮件] 发送失败：${err && err.message ? err.message : err}`);
        });
    }
    return event.hits.length;
  }

  return { handleHit };
}
