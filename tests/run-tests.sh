#!/usr/bin/env bash
# 回归测试：对样本 pcap 跑 Lua dissector，断言解析出 TLCP 帧
# 依赖: tshark；样本缺失时先跑 samples/gen-samples.sh
set -euo pipefail

DIR="$(cd "$(dirname "$0")/.." && pwd)"
LUA="$DIR/dissector/tlcp.lua"
PCS="$DIR/samples/pcaps"
FAIL=0

shopt -s nullglob
PCS_FOUND=("$PCS"/*.pcap)
if [ ${#PCS_FOUND[@]} -eq 0 ]; then
  echo "⚠ 无样本 pcap——先运行 ./samples/gen-samples.sh 生成"; exit 1
fi

for f in "${PCS_FOUND[@]}"; do
  n=$(tshark -X "lua_script:$LUA" -r "$f" -Y tlcp 2>/dev/null | wc -l | tr -d ' ')
  if [ "$n" -gt 0 ]; then
    echo "✓ $(basename "$f"): 解析出 $n 个 TLCP 帧"
  else
    echo "✗ $(basename "$f"): 未解析出 TLCP 帧"; FAIL=1
  fi
  # 断言版本号字段被正确识别
  v=$(tshark -X "lua_script:$LUA" -r "$f" -Y tlcp -T fields -e tlcp.version 2>/dev/null | grep -c "0x0101" || true)
  [ "$v" -gt 0 ] && echo "  版本字段 0x0101 命中 $v 处" || { echo "  ✗ 版本字段未命中"; FAIL=1; }
done

exit $FAIL
