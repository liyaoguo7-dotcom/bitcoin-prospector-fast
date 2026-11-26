// 命中邮件通知（nodemailer 走 SMTP）。
//
// 默认发送开：HIT_MAIL_ENABLED 不设就是 1；设成 0 / false / no / off 才关闭。
// 但用户名或应用专用密码没配时不发：启动时记一行警告，继续挖矿，绝不崩、
// 绝不反复重试刷日志。
// 默认走 Gmail SMTP：smtp.gmail.com:587，认证用 Gmail 应用专用密码（16 位）。
// 发件、收件默认都是 liyaoguo7@gmail.com，均可用环境变量改。
// 邮件只写正文，不带任何附件：found.txt 绝不离开服务器。正文里绝不出现私钥。
import nodemailer from 'nodemailer';

export const DEFAULT_MAIL = {
  host: 'smtp.gmail.com',
  port: 587,
  from: 'liyaoguo7@gmail.com',
  to: 'liyaoguo7@gmail.com',
};

const OFF_VALUES = new Set(['0', 'false', 'no', 'off']);

export class Mailer {
  // transporter：带 sendMail 方法的 nodemailer transporter（生产用 SMTP，
  // 自测用 stub 传输）。from / to 为字符串。
  constructor(transporter, from, to) {
    this.transporter = transporter;
    this.from = from;
    this.to = to;
  }

  // hit: { time, host, hits: [{ type, address, balance: BigInt|number|string }] }
  // 正文只写时间、地址、类型、余额，加一句私钥在服务器 found.txt 里；
  // 正文和标题里绝不出现私钥，也不带附件。失败只返回 false，绝不抛错。
  async sendHit(hit) {
    const lines = hit.hits.map(
      (h) =>
        `地址：${h.address}\n类型：${h.type}\n余额：${h.balance} 聪`,
    );
    const text =
      `BitcoinProspector 命中了一把带余额的私钥。\n\n` +
      `时间：${hit.time}\n` +
      `主机：${hit.host}\n\n` +
      lines.join('\n\n') +
      `\n\n私钥在服务器上的 found.txt 里，请自行去服务器查看。\n`;
    try {
      await this.transporter.sendMail({
        from: this.from,
        to: this.to,
        subject: 'BitcoinProspector 命中',
        text,
      });
      return true;
    } catch (err) {
      console.error(`[邮件] 发送失败：${err && err.message ? err.message : err}`);
      return false;
    }
  }
}

// 从环境变量建 Mailer。返回 { mailer, status, warning?, to? }：
//   status 'enabled'：可用；'disabled'：HIT_MAIL_ENABLED 明确关了；
//   'unconfigured'：默认开但没配用户名或应用专用密码，warning 里有一行启动警告。
export function createMailerFromEnv(env = process.env) {
  const enabledRaw = env.HIT_MAIL_ENABLED;
  if (
    enabledRaw !== undefined &&
    OFF_VALUES.has(String(enabledRaw).trim().toLowerCase())
  ) {
    return { mailer: null, status: 'disabled' };
  }
  const user = env.HIT_MAIL_USER;
  const pass = env.HIT_MAIL_PASS;
  if (!user || !pass) {
    return {
      mailer: null,
      status: 'unconfigured',
      warning:
        '命中邮件未配置：未设置 HIT_MAIL_USER 或 HIT_MAIL_PASS，命中时不发邮件（程序继续挖矿）',
    };
  }
  const host = env.HIT_MAIL_HOST || DEFAULT_MAIL.host;
  const port = parseInt(env.HIT_MAIL_PORT || String(DEFAULT_MAIL.port), 10);
  const transporter = nodemailer.createTransport({
    host,
    port,
    secure: port === 465,
    auth: { user, pass },
  });
  const from = env.HIT_MAIL_FROM || DEFAULT_MAIL.from;
  const to = env.HIT_MAIL_TO || DEFAULT_MAIL.to;
  return {
    mailer: new Mailer(transporter, from, to),
    status: 'enabled',
    to,
  };
}

// 自测用：直接给一个 transporter（例如 nodemailer.createTransport(stub)）。
export function createMailerForTest(transporter, from, to) {
  return new Mailer(transporter, from, to);
}
