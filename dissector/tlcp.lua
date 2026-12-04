--[[
  tlcp.lua — TLCP (GB/T 38636) 记录层/握手解析 MVP
  兼容 Wireshark 2.6+ 的 Lua API（统信/麒麟源内版本实测目标）。

  用法:
    tshark -X lua_script:tlcp.lua -r sample.pcap
    或将本文件放入 Wireshark 个人/全局插件目录

  识别原理: TLCP 记录层版本号恒为 0x0101，任何 TLS 版本都不会用该值，
  启发式可无歧义地与 TLS 流量区分。
--]]

local tlcp = Proto("tlcp", "TLCP (GB/T 38636)")

-- 字段定义
local f_version      = ProtoField.uint16("tlcp.version", "Version", base.HEX)
local f_content_type = ProtoField.uint8("tlcp.content_type", "Content Type", base.HEX, {
  [20] = "Change Cipher Spec", [21] = "Alert", [22] = "Handshake", [23] = "Application Data"
})
local f_rec_len      = ProtoField.uint16("tlcp.record_length", "Record Length", base.DEC)
local f_hs_type      = ProtoField.uint8("tlcp.handshake_type", "Handshake Type", base.HEX, {
  [1] = "Client Hello", [2] = "Server Hello", [11] = "Certificate",
  [16] = "Client Key Exchange", [20] = "Finished"
})
local f_hs_len       = ProtoField.uint24("tlcp.handshake_length", "Handshake Length", base.DEC)
local f_hello_ver    = ProtoField.uint16("tlcp.hello_version", "Hello Version", base.HEX)
local f_random       = ProtoField.bytes("tlcp.random", "Random")
local f_sid_len      = ProtoField.uint8("tlcp.session_id_length", "Session ID Length", base.DEC)
local f_sid          = ProtoField.bytes("tlcp.session_id", "Session ID")
local f_csuites_len  = ProtoField.uint16("tlcp.cipher_suites_length", "Cipher Suites Length", base.DEC)
local f_csuite       = ProtoField.uint16("tlcp.cipher_suite", "Cipher Suite", base.HEX, {
  [0xE011] = "ECDHE_SM4_SM3", [0xE013] = "ECC_SM4_SM3",
  [0xE015] = "IBC_SM4_SM3",   [0xE017] = "RSA_SM4_SM3",
  [0xE019] = "RSA_SM4_SHA256"
  -- TODO: GCM 套件编号待对照 GB/T 38636 套件表校准后补全
})
local f_comp_len     = ProtoField.uint8("tlcp.compression_methods_length", "Compression Methods Length", base.DEC)
local f_cert_total   = ProtoField.uint24("tlcp.certificates_length", "Certificates Length", base.DEC)
local f_cert_len     = ProtoField.uint24("tlcp.certificate_length", "Certificate Length", base.DEC)
local f_cert         = ProtoField.bytes("tlcp.certificate", "Certificate (DER)")
local f_alert_level  = ProtoField.uint8("tlcp.alert_level", "Alert Level", base.DEC, {[1]="Warning",[2]="Fatal"})
local f_alert_desc   = ProtoField.uint8("tlcp.alert_description", "Alert Description", base.DEC)

tlcp.fields = {
  f_version, f_content_type, f_rec_len, f_hs_type, f_hs_len, f_hello_ver,
  f_random, f_sid_len, f_sid, f_csuites_len, f_csuite, f_comp_len,
  f_cert_total, f_cert_len, f_cert, f_alert_level, f_alert_desc
}

-- 解析单条握手消息（从 record payload 的 offset 开始）
local function dissect_handshake(buffer, tree, offset, payload_len)
  local hs = tree:add(buffer(offset, payload_len), "Handshake")
  local pos = offset
  hs:add(f_hs_type, buffer(pos, 1)); pos = pos + 1
  hs:add(f_hs_len, buffer(pos, 3));  pos = pos + 3
  local msg_type = buffer(offset, 1):uint()
  local body_len = payload_len - 4

  if msg_type == 1 or msg_type == 2 then  -- ClientHello / ServerHello
    hs:add(f_hello_ver, buffer(pos, 2)); pos = pos + 2
    hs:add(f_random, buffer(pos, 32));    pos = pos + 32
    local sid_len = buffer(pos, 1):uint()
    hs:add(f_sid_len, buffer(pos, 1));    pos = pos + 1
    if sid_len > 0 then hs:add(f_sid, buffer(pos, sid_len)); pos = pos + sid_len end
    if msg_type == 1 then  -- ClientHello: 套件列表
      local cs_len = buffer(pos, 2):uint()
      hs:add(f_csuites_len, buffer(pos, 2)); pos = pos + 2
      local i = 0
      while i < cs_len and pos + 1 < offset + payload_len do
        hs:add(f_csuite, buffer(pos, 2)); pos = pos + 2; i = i + 2
      end
    else  -- ServerHello: 单一套件
      hs:add(f_csuite, buffer(pos, 2)); pos = pos + 2
    end
    local comp_len = buffer(pos, 1):uint()
    hs:add(f_comp_len, buffer(pos, 1))
  elseif msg_type == 11 then  -- Certificate（TLCP 双证书: 先签名证书后加密证书）
    hs:add(f_cert_total, buffer(pos, 3)); pos = pos + 3
    local idx = 0
    while pos + 3 <= offset + payload_len do
      local clen = buffer(pos, 3):uint()
      local label = (idx == 0) and " (sign cert)" or (idx == 1) and " (encrypt cert)" or ""
      local ct = hs:add(buffer(pos, 3 + clen), "Certificate[" .. idx .. "]" .. label)
      ct:add(f_cert_len, buffer(pos, 3)); pos = pos + 3
      ct:add(f_cert, buffer(pos, clen));  pos = pos + clen
      idx = idx + 1
    end
  else
    -- CKE / Finished / 其他: 暂按不透明数据处理（加密后内容本就不可读）
    hs:add(buffer(pos, body_len > 0 and body_len or 0), "Opaque (" .. body_len .. " bytes)")
  end
end

-- 主解析：一个 TCP 段可含多条记录
function tlcp.dissector(buffer, pinfo, tree)
  pinfo.cols.protocol = "TLCP"
  local t = tree:add(tlcp, buffer(), "TLCP")
  local offset, total = 0, buffer:len()
  while offset + 5 <= total do
    local ctype = buffer(offset, 1):uint()
    local reclen = buffer(offset + 3, 2):uint()
    local rec = t:add(buffer(offset, 5 + reclen), "Record")
    rec:add(f_content_type, buffer(offset, 1))
    rec:add(f_version, buffer(offset + 1, 2))
    rec:add(f_rec_len, buffer(offset + 3, 2))
    if offset + 5 + reclen > total then
      -- 记录不完整（跨段）：TODO 基于 pinfo.can_desegment 的 TCP 重组支持
      rec:add_expert_info(PI_REASSEMBLE, PI_WARN, "记录跨 TCP 段，本版仅解析到此处")
      break
    end
    local body = offset + 5
    if ctype == 22 then
      dissect_handshake(buffer, rec, body, reclen)
    elseif ctype == 21 and reclen >= 2 then
      rec:add(f_alert_level, buffer(body, 1))
      rec:add(f_alert_desc, buffer(body + 1, 1))
    end
    offset = body + reclen
  end
end

-- 启发式注册：content_type 合法 + 版本号 0x0101（TLS 全系不用此值，可无歧义认领）
local function tlcp_heuristic(buffer, pinfo, tree)
  if buffer:len() < 3 then return false end
  local ctype = buffer(0, 1):uint()
  if ctype < 20 or ctype > 23 then return false end
  if buffer(1, 2):uint() ~= 0x0101 then return false end
  tlcp.dissector(buffer, pinfo, tree)
  return true
end

register_heuristic("tcp", tlcp_heuristic)
