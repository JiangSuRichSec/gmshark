#!/usr/bin/env bash
# 用铜锁(Tongsuo)在回环接口自建 TLCP 服务端，生成测试 pcap。
# 全部自签证书、仅 127.0.0.1，不含任何真实业务流量。
#
# 依赖: 铜锁 8.4.x（**必须 ./config enable-ntls 编译**，且 8.5.0 CLI 无 NTLS 不可用）
#       tcpdump、bash
# 环境变量: TONGSUO=铜锁可执行文件路径（默认 tongsuo）
# 参数口径见 ci-smoke.sh 文件头的校准记录（-enable_ntls -ntls 双标志等 7 条）
set -euo pipefail

TONGSUO="${TONGSUO:-tongsuo}"
CIPHER='ECC-SM2-SM4-CBC-SM3:@SECLEVEL=0'
DIR="$(cd "$(dirname "$0")" && pwd)"
CERTS="$DIR/certs"; KEYS="$DIR/keys"; PCAPS="$DIR/pcaps"
PORT=44330
mkdir -p "$CERTS" "$KEYS" "$PCAPS"

echo "==> [1/4] SM2 自签 CA + 双端双证书"
"$TONGSUO" ecparam -name SM2 -genkey -noout -out "$KEYS/ca.key"
"$TONGSUO" req -new -x509 -sm3 -key "$KEYS/ca.key" -out "$CERTS/ca.pem" \
  -subj "/CN=gmshark Test CA" -days 3650
for who in srv cli; do
  for role in sign enc; do
    "$TONGSUO" ecparam -name SM2 -genkey -noout -out "$KEYS/$who-$role.key"
    "$TONGSUO" req -new -sm3 -key "$KEYS/$who-$role.key" \
      -out "$CERTS/$who-$role.csr" -subj "/CN=$who"
    "$TONGSUO" x509 -req -sm3 -in "$CERTS/$who-$role.csr" \
      -CA "$CERTS/ca.pem" -CAkey "$KEYS/ca.key" -CAcreateserial \
      -out "$CERTS/$who-$role.pem" -days 3650
  done
done

echo "==> [2/4] 启动 s_server 并抓包"
tcpdump -U -i lo -w "$PCAPS/tlcp-handshake.pcap" "tcp port $PORT" &
TCPDUMP_PID=$!
trap 'kill $TCPDUMP_PID $SERVER_PID 2>/dev/null || true' EXIT
sleep 1
SERVER_PID=""
"$TONGSUO" s_server -enable_ntls -ntls -accept "$PORT" \
  -cert "$CERTS/srv-sign.pem" -key "$KEYS/srv-sign.key" \
  -enc_cert "$CERTS/srv-enc.pem" -enc_key "$KEYS/srv-enc.key" \
  -cipher "$CIPHER" -quiet >/dev/null 2>&1 &
SERVER_PID=$!

echo "==> [3/4] 客户端发起 TLCP 握手"
sleep 1
printf 'GET / HTTP/1.0\r\n\r\n' | timeout 8 "$TONGSUO" s_client -enable_ntls -ntls \
  -connect "127.0.0.1:$PORT" -CAfile "$CERTS/ca.pem" \
  -cipher "$CIPHER" \
  -cert "$CERTS/cli-sign.pem" -key "$KEYS/cli-sign.key" \
  -enc_cert "$CERTS/cli-enc.pem" -enc_key "$KEYS/cli-enc.key" >/dev/null 2>&1 || true

sleep 1
kill "$SERVER_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
trap - EXIT

echo "完成: $PCAPS/tlcp-handshake.pcap"
echo "验证: tshark -X lua_script:$DIR/../dissector/tlcp.lua -r $PCAPS/tlcp-handshake.pcap"
