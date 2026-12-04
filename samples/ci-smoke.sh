#!/usr/bin/env bash
# CI 冒烟测试：生成 SM2 双证书并完成一次 TLCP 握手即绿。
# 与 gen-samples.sh 的差异：不抓 pcap（tcpdump 需 root 预配置），只验证铜锁链路本身。
#
# —— 2026-12-03 Mac 实机校准记录（铜锁 8.4.0）——
# 1. 必须 enable-ntls 编译（默认关闭！./config enable-ntls）
# 2. 客户端/服务端都要 -enable_ntls -ntls 双标志（只给 -ntls 会走错状态机直接 internal error）
# 3. 套件全名：ECC-SM2-SM4-CBC-SM3 / ECDHE-SM2-SM4-CBC-SM3（旧名 ECC-SM4-SM3 不识别）
# 4. 客户端也需要双证书（-cert/-key/-enc_cert/-enc_key）
# 5. 服务端后台运行必须 -quiet（否则 stdin EOF 秒退）
# 6. 8.5.0 的 CLI 应用层无 NTLS（-ntls 选项不存在），只能用 8.4.x
# 7. 遗留：macOS 上官方测试证书+全参数正确仍 alert40 no shared cipher——待 Linux 环境
#    （Armbian CI）复验，或查铜锁 Gitee issue
set -euo pipefail

TS="${TONGSUO:-tongsuo}"
CIPHER='ECC-SM2-SM4-CBC-SM3:@SECLEVEL=0'
D="$(mktemp -d)"
PORT=44330
SERVER_PID=""
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT

# 可移植 timeout：Linux 用 timeout，macOS 用 gtimeout 或 perl alarm 兜底
if command -v timeout >/dev/null; then TO() { timeout "$@"; }
elif command -v gtimeout >/dev/null; then TO() { gtimeout "$@"; }
else TO() { local t=$1; shift; perl -e 'alarm shift; exec @ARGV' "$t" "$@"; }
fi

echo "== [1/3] SM2 自签 CA + 双端双证书"
"$TS" ecparam -name SM2 -genkey -noout -out "$D/ca.key"
"$TS" req -new -x509 -sm3 -key "$D/ca.key" -out "$D/ca.pem" \
  -subj "/CN=gmshark CI CA" -days 365
for who in srv cli; do
  for role in sign enc; do
    "$TS" ecparam -name SM2 -genkey -noout -out "$D/$who-$role.key"
    "$TS" req -new -sm3 -key "$D/$who-$role.key" -out "$D/$who-$role.csr" \
      -subj "/CN=$who"
    "$TS" x509 -req -sm3 -in "$D/$who-$role.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" \
      -CAcreateserial -out "$D/$who-$role.pem" -days 365
  done
done

echo "== [2/3] TLCP 握手（服务端）"
"$TS" s_server -enable_ntls -ntls -accept "$PORT" \
  -cert "$D/srv-sign.pem" -key "$D/srv-sign.key" \
  -enc_cert "$D/srv-enc.pem" -enc_key "$D/srv-enc.key" \
  -cipher "$CIPHER" -quiet >/dev/null 2>&1 &
SERVER_PID=$!
sleep 2

echo "== [3/3] TLCP 握手（客户端）"
printf 'GET / HTTP/1.0\r\n\r\n' | TO 10 "$TS" s_client -enable_ntls -ntls \
  -connect "127.0.0.1:$PORT" -CAfile "$D/ca.pem" \
  -cipher "$CIPHER" \
  -cert "$D/cli-sign.pem" -key "$D/cli-sign.key" \
  -enc_cert "$D/cli-enc.pem" -enc_key "$D/cli-enc.key" >"$D/cli.log" 2>&1 || true

kill $SERVER_PID 2>/dev/null || true; SERVER_PID=""

echo "-- 客户端输出摘要 --"
grep -E "Cipher is|Verify return code|Protocol" "$D/cli.log" | head -4 || head -15 "$D/cli.log"

# 断言：协商出真实套件（排除 (NONE) 假阳性）
if grep -q "Cipher is" "$D/cli.log" && ! grep -q "Cipher is (NONE)" "$D/cli.log"; then
  echo "SMOKE_PASS: TLCP 握手成功"
else
  echo "SMOKE_FAIL: 未协商出套件（对照文件头校准记录排查）"
  exit 1
fi
