# BitcoinProspector（快版）

随机生成比特币私钥，在本地布隆过滤器里查对应的地址有没有余额。
不用比特币节点，不联网，不调任何 API。命中才写 `found.txt`。

> 定位先说清楚：这就是个学习小玩具，主要作用是让服务器保持有活干。
> 撞上带钱地址的概率几乎为零，别指望靠它赚到币。原项目作者王小庄也是这么说的。

## 为什么比原版快

原版每次调本地节点的 `scantxoutset`，不管查 1 个还是 1 万个地址，
都要把整个 UTXO 集扫一遍，主网一次要几分钟，一批 3000 把摊下来
有效速度只有每秒 10 到 17 把。

新版不经过节点：先把有钱地址做成布隆过滤器（124.5 MB，5448 万个地址，
0.01% 误报率）放内存里，每把私钥算出公钥、哈希之后直接在过滤器里查，
查一次只要零点零几微秒。瓶颈只剩下算公钥那一步。
实测速度见下面“速度”一节，比原版快几十倍以上。

## 怎么装

需要 Node.js 18 或更新。Nodaroo 服务器上已经有 Node.js，直接用。

```sh
git clone <这个仓库>
cd bitcoin-prospector-fast
npm install
```

只装三个运行依赖：`@noble/curves`（算 secp256k1 公钥和 P2TR）、
`bech32`（编 bech32 / bech32m 地址）、`nodemailer`（命中邮件）。
没有需要编译的原生模块。`bitcoinjs-lib` 只在自测里拿来交叉核对地址，
是 dev 依赖，服务器上跑不需要装。

## 过滤器：先下载，再跑

正式过滤器已建好（2026-11-26），来源是比特币 UTXO 快照
`utxo-937817.dat.zst`（7.9 GB，区块高度 937817，2026 年 2 月的快照）。
快照按 Bitcoin Core 的 `dumptxoutset` 格式解析
（对照 Core 自带的 `contrib/utxo-tools/utxo_to_sqlite.py` v29.1，
前 20 万条逐条比对过，txid、金额、脚本全对），
164,547,146 条 UTXO，去重后 54,485,309 个有钱地址：
legacy（P2PKH / P2SH / P2WPKH 的 hash160）49,706,018 个，
taproot（P2TR 的 x 坐标）4,779,291 个。

四个文件见过滤器仓库的 Releases（liyaoguo7-dotcom/bitcoin-prospector-filter），
下下来放进同一个目录（默认 `./filter`），大小和 SHA256 如下：

| 文件 | 大小 | SHA256 |
| ---- | ---- | ------ |
| `filter.bin` | 130,560,486 字节（124.5 MB） | `7237213ee58ee8acba02c2db39a896da5c72ba1529c70bd69ec70a861ff55164` |
| `legacy.bin` | 1,391,768,504 字节（1.33 GB） | `6f1b4250a5008c44af501345d75fb74748279f632db17575dcb92e9ec3ddd0dc` |
| `taproot.bin` | 191,171,640 字节（182 MB） | `107a7de60c2cecf93d6aa21a48937ee30d1b332d5d8fecf07e7b1c30dbf10c64` |
| `manifest.json` | 685 字节 | （见过滤器仓库里的 manifest.json，含三文件的 SHA256 和生成时间） |

四个文件一共约 1.71 GB。下载完先对 SHA256，`filter.bin` 和两个精确名单
缺一个都跑不起来。`manifest.json` 里写着来源区块高度 937817、
两类条目数、各文件 SHA256、生成时间。

自己想重建正式过滤器（不在服务器上做，服务器上不留那 7.9 GB 快照）：

```sh
node tools/parse-snapshot.mjs <utxo-937817.dat> work/buckets
node tools/build-filter-streaming.mjs work/buckets filter --block-height 937817
node tools/verify-filter.mjs filter
```

`build-filter.js` 也可以从地址清单 TSV 直接建过滤器（小清单、自测用）：

```sh
node build-filter.js <地址清单.tsv> filter --block-height <区块高度>
```

地址清单是四列：地址、余额（聪）、类型、预期（hit/miss，可选），用 Tab 或逗号隔开，
`#` 开头是注释行。P2PKH / P2SH / P2WPKH 解回 20 字节 hash160，
P2TR 解回 32 字节 x 坐标；同一个 hash160 出现多次时余额相加。
生成四个文件：`filter.bin`（布隆过滤器）、`legacy.bin`、
`taproot.bin`（两个精确名单，防布隆误报）、`manifest.json`
（来源区块高度、条目数、各文件 SHA256、生成时间）。

## 怎么跑

```sh
./run.sh
```

`run.sh` 就是一句 `nice -n 10 node prospector.js`：降优先级跑，
把 CPU 让给 VLESS 节点（端口 25765）。VLESS 平时基本是空闲的 IO，
不会被抢死；如果节点卡了，先停这个再查别的原因。

后台跑：

```sh
nohup ./run.sh > run.log 2>&1 &
tail -f run.log
```

环境变量：

| 变量 | 默认值 | 说明 |
| ---- | ------ | ---- |
| `WORKERS` | `2` | worker 线程数，一核一个；Nodaroo 是 2 核，默认 2 |
| `FILTER_DIR` | `./filter` | 过滤器目录（filter.bin、legacy.bin、taproot.bin、manifest.json） |
| `FOUND_FILE` | `./found.txt` | 命中记录文件 |
| `COUNT` | `0` | 查满多少把后停，0 = 一直跑；也可以用 `--count N`。实际查的数量可能比 N 略多，因为 worker 会跑完当前一批（1000 把）再停 |
| `SPEED_LOG_SEC` | `60` | 每隔多少秒打一行速度日志 |
| `HIT_MAIL_ENABLED` | `1` | 命中邮件默认开；设成 `0` 关闭 |
| `HIT_MAIL_HOST` | `smtp.gmail.com` | 发信 SMTP 服务器 |
| `HIT_MAIL_PORT` | `587` | 发信 SMTP 端口 |
| `HIT_MAIL_USER` | （无，必须设） | Gmail 邮箱地址 |
| `HIT_MAIL_PASS` | （无，必须设） | Gmail 应用专用密码（16 位），见下面 |
| `HIT_MAIL_FROM` | `liyaoguo7@gmail.com` | 发件地址 |
| `HIT_MAIL_TO` | `liyaoguo7@gmail.com` | 收件地址 |

## 怎么停

前台跑按 `Ctrl+C`，会干净停：主线程让 worker 停下、打一行结束汇总再退出。
后台跑用 `kill <进程号>`（SIGTERM，一样干净停），不要用 `kill -9`。

找进程号：`ps aux | grep prospector.js`，第一列后面的数字就是。

## 怎么看速度

每分钟打一行，例如：

```text
[2026-11-25T15:00:00.000Z] 速度 8,432 把/秒（本分钟） | 累计 1,234,567 把 | 命中 0 | 主进程内存 512 MB
```

速度是本分钟平均每秒查了多少把私钥，累计是启动以来总数，
命中是确认命中的次数（正常一直是 0），内存是主进程的 RSS
（每个 worker 里还有一份过滤器，124.5 MB 左右，正式过滤器）。

本机实测（这台受限的虚拟机，CPU 只有 1.5 核共享，偏慢；
`node bench.js` 的输出原样，几次跑的结果）：单核全流程约 600 把/秒
（602、621、576），双 worker 全流程 400 到 800 把/秒（波动大），
布隆查约 14.3 万到 16.2 万次/秒。
双 worker 有时比单核还慢，是因为这台机器的核是共享受限的，
两个 worker 抢同一份 CPU；Nodaroo 是 2 个核，正常应该接近单核 2 倍，
上线后以服务器上 `node bench.js` 的实测为准。
原版有效速度每秒 10 到 17 把，这里双 worker 400 到 800 把/秒，
是原版的约 25 到 80 倍；Nodaroo 上会更快。
`bench.js` 输出单核、双 worker、布隆三项，供对照。

## 命中了怎么办

命中时日志里打一行，`found.txt` 里追加一行，格式：

```text
时间 host=主机名 type=地址类型 address=地址 balance=余额（聪） privkey=私钥hex
```

`type` 是 `P2PKH/P2WPKH` 或 `P2TR`。P2PKH 和 P2WPKH 共用同一个
hash160，所以这一行里的余额是该 hash160 下所有地址的合计，
address 写的是 P2PKH 形式；拿到私钥后 P2PKH 和 P2WPKH 两个地址都要查。
P2TR 行里的私钥是 tweaked 之后的、能直接花的钥匙
（内钥奇 Y 时还要先取反再加 tweak），不是原始随机私钥；
P2PKH / P2WPKH 行里的才是原始私钥。原始私钥花不了 P2TR 地址，
别拿错了。

命中后要做的事：

1. 先别激动。余额是快照当时的数，快照是 2026 年 2 月的，
   这笔钱可能早就花掉了。先去网上（比如 mempool.space）查一下
   这个地址现在到底还有没有余额。
2. **铁律：撞上有余额的地址，币绝不能动，那是别人的。**
   命中只写本地 `found.txt`，不外传私钥，更不能把币转走。
   这个程序是学习小玩具，不是赚钱的路子。
3. `found.txt` 只在服务器本地。容器没了文件就没了，
   确认有钱后自己手动把 `found.txt` 拷下来，别只留在服务器上。
4. 私钥绝不要发到群里、不要贴给任何人。谁拿到私钥谁就能把钱转走。

## 命中邮件通知

命中时会发一封邮件通知，默认开着（`HIT_MAIL_ENABLED` 默认 1）。
没配好用户名或应用专用密码时，启动只警告一行，继续挖矿，
绝不会崩、绝不会反复重试刷日志；明确不想收就设 `HIT_MAIL_ENABLED=0`。

默认走 Gmail SMTP（smtp.gmail.com:587），认证用 Gmail 应用专用密码。
去 myaccount.google.com，点“安全性”，先确认两步验证已开，
再进“应用专用密码”，新建一个，名字写 BitcoinProspector 之类的，
生成的 16 位密码填进服务器的环境变量 `HIT_MAIL_PASS`。
注意：应用专用密码只显示一次，丢了就重建一个；不要用 Gmail 登录密码，
Gmail 不允许普通密码走 SMTP，会被拒绝。

密码由你自己在服务器上设进环境变量，绝不写进代码、绝不写进 README、
也不要在聊天里发。发件、收件默认都是 liyaoguo7@gmail.com，
`HIT_MAIL_FROM`、`HIT_MAIL_TO` 可以改。

邮件标题是 `BitcoinProspector 命中`。正文只写时间、地址、类型、余额，
再加一句私钥在服务器上的 `found.txt` 里、请自行去服务器查看。
**邮件不带附件，正文里也没有私钥。** 这样设计的原因：
邮件一发就离开了服务器、会留在收件箱里，邮箱被盗就等于私钥泄露；
现在邮件里没有私钥，就算邮件被截获也丢不了钥匙，钥匙只留在服务器
本地的 `found.txt` 里。命中后自己去服务器把 `found.txt` 拷下来。

## 自测怎么跑

```sh
npm test
```

自测内容（必须全部通过才算完工）：

1. 已知私钥 0x01 的 P2PKH、P2WPKH 是公开标准向量。
2. 100 个随机私钥，三种地址和 bitcoinjs-lib 逐个比对，全对（含 P2TR）。
3. 用创世地址、1Feex、一个 bc1q、一个 bc1p 真实有钱地址建测试过滤器，
   探这些地址必须命中且余额对得上；10000 个随机 hash160 误报小于 1%。
4. 端到端：私钥 0x02 的三个地址放进测试过滤器，走完整流程，
   `found.txt` 里出现对应行，余额和私钥都对。
5. 邮件：默认开但没配好时只警告不发；`HIT_MAIL_ENABLED=0` 时关闭；
   配好后命中恰好发一封，无附件，正文无私钥、有 found.txt 提示；
   同一把命中喂两次仍只发一封；没命中一次都不发；发信失败不崩。
6. `--count 20000` 真跑，速度日志正常打印、正常结束。

## 诚实说明

- 命中概率几乎为零。比特币私钥空间是 2 的 256 次方，
  有钱地址只有 54,485,309 个（2026 年 2 月快照）。跑一年也几乎不可能撞上。
  这个程序的作用是让服务器有活干，不是赚钱。
- 快照是 2026 年 2 月的。之后新出现有钱的地址查不到（漏报），
  之后已经花掉的地址还留在过滤器里（命中了也要去网上再核对一次）。
  想更新就重新下一份快照、重新生成过滤器。
- 布隆过滤器有 0.01% 的误报率，误报会被精确名单挡掉，
  不会写进 `found.txt`。精确名单是排序好的定长二进制文件，
  用二分查找确认，平时几乎不触发。
- 程序本身不联网、不调任何 API、不上传任何东西。
  唯一的对外动作是命中邮件（上面一节），而且邮件里没有私钥。
