# TLCP 协议笔记（转写）

> **版权纪律**：本笔记为独立转写，只含条目引用与自己整理的表格/图，
> **不复贴 GB/T 38636 原文段落与图表**。正式文本请通过官方渠道获取。
> 精读来源：本仓库作者对标准的学习笔记 + 铜锁实现的对照实验。

## 1. 记录层（Record Layer）

每条记录 5 字节头 + 变长体：

| 字段 | 长度 | 说明 |
|---|---|---|
| content_type | 1 | 与 TLS 同值域：20=CCS / 21=Alert / 22=Handshake / 23=AppData |
| version | 2 | **恒为 0x0101**（识别 TLCP 的无歧义特征；TLS 系用 0x0300~0x0304） |
| length | 2 | 体长 |

## 2. 握手速览

- **ClientHello**：version(0x0101) + random(32) + session_id + 套件列表 + 压缩方法（结构同 TLS1.2，版本号与套件不同）
- **ServerHello**：选定套件（单值）
- **Certificate（双证书）**：与 TLS 最大的结构差异——服务端证书列表依次为**签名证书、加密证书**，两张均为 SM2 证书；签名证书用于握手签名校验，加密证书用于密钥交换中加密预主密钥
- **ClientKeyExchange**：用加密证书公钥（SM2）加密的预主密钥
- PRF 基于SM3（TLS 系是 SHA-256/MD5 组合）

## 3. 套件编号（已核实部分）

| 编号 | 套件 | 备注 |
|---|---|---|
| 0xE011 | ECDHE_SM4_SM3 | 主流默认 |
| 0xE013 | ECC_SM4_SM3 | 静态 ECDH |
| 0xE015 | IBC_SM4_SM3 | 标识密码，少见 |
| 0xE017 | RSA_SM4_SM3 | 混合国际算法 |
| 0xE019 | RSA_SM4_SHA256 | |
| TODO | GCM 系套件 | 对照套件表校准后补（见 dissector/tlcp.lua 注释） |

## 4. 解密路线（二期设计）

思路对齐 TLS 的 SSLKEYLOGFILE 体验：TLCP 侧需要导出的秘密是
预主密钥/主密钥（SM3-PRF 派生），由铜锁侧打日志（或调试钩子）输出，
dissector 读取 keylog 文件做 SM4 解密与 SM3 校验。
具体文件格式在二期定稿时写入本文（先占位，防止重复设计）。
