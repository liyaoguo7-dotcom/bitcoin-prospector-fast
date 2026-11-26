#!/bin/sh
# 在 Nodaroo 上以后台低优先级运行 BitcoinProspector。
# nice -n 10 让出 CPU 给 VLESS 节点（端口 25765），节点卡了随时停这个。
# 用法：
#   ./run.sh                        前台跑（Ctrl+C 干净停）
#   nohup ./run.sh > run.log 2>&1 &   后台跑，看日志：tail -f run.log
# 环境变量见 README（WORKERS、FILTER_DIR、HIT_MAIL_* 等）。
cd "$(dirname "$0")" || exit 1
exec nice -n 10 node prospector.js "$@"
