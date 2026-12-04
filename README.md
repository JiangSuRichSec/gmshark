# gmshark — 国密 TLCP 抓包分析工具

> 让 Wireshark / tcpdump 看懂国密：TLCP（GB/T 38636）协议解析 + SM2 密钥日志解密。
> 信创终端国密工具链的第一件：[JiangSuRichSec](https://github.com/JiangSuRichSec) 出品。

## 为什么需要它

标准 Wireshark **不识别 TLCP**——抓到的国密 HTTPS 流量显示为一堆 TCP 裸数据或误判。现有解法只有闭源的「电信数智版 Wireshark 3.7.1」（旧分支、无源码）。密评自证、国密网关调试的从业者长期没有顺手的开源工具。

gmshark 的路线：

1. **Lua dissector（现在）**：放进 Wireshark 插件目录即用，兼容统信/麒麟源内 Wireshark 2.6+ 老版本
2. **SM2 密钥日志解密（二期）**：对齐 `SSLKEYLOGFILE` 体验
3. **C dissector + tcpdump printer（二期）**：性能与 CLI 场景
4. **推 upstream（终局）**：TLCP 支持进入 Wireshark/tcpdump 主线，维护成本归零

## 快速开始

**方式一：临时加载（tshark / Wireshark 均可）**

```bash
tshark -X lua_script:dissector/tlcp.lua -r sample.pcap
```

**方式二：装成插件（一劳永逸）**

```bash
# 个人插件目录（按 Wireshark 版本创建，如 2.6 / 3.6）
mkdir -p ~/.local/lib/wireshark/plugins/$(tshark -v | head -1 | grep -oE '[0-9]+\.[0-9]+')/
cp dissector/tlcp.lua ~/.local/lib/wireshark/plugins/*/
```

加载后 TLCP 流量会显示为 `TLCP` 协议树：记录层（content type / version 0x0101）、握手（ClientHello / ServerHello 的国密套件、双证书结构）。

**生成测试样本流量**（全自签，无真实业务）：

```bash
# 依赖：铜锁 Tongsuo 8.4+（https://tongsuo.net）+ tcpdump
./samples/gen-samples.sh
ls samples/pcaps/
```

## 支持范围（v0.0.x MVP）

| 已解析 | 说明 |
|---|---|
| 记录层 | content_type / version(0x0101) / length，一包多记录 |
| ClientHello | 版本、随机数、会话 ID、国密套件表（ECDHE/ECC/IBC/RSA × SM4-SM3） |
| ServerHello | 选定套件 |
| Certificate | **双证书结构**（签名证书+加密证书逐张标注） |
| Alert / AppData | 基本字段 |

未覆盖（见路线图）：SM2 keylog 解密、加密握手消息内部字段、TCP 重组边界的高级场景。

## 声明

- 本项目是**调试/测试工具**，不构成商用密码产品认证，亦不代表满足密评要求的充分条件
- Wireshark® 与 tcpdump 是各自权利人的商标；本项目为**非官方**第三方插件，与 Wireshark Foundation / tcpdump 项目无隶属关系
- 本项目**不包含任何 GB/T、GM/T 标准文本原文**；`docs/` 下的协议笔记为独立转写，正式标准文本请通过官方渠道获取
- 测试样本全部由铜锁 `s_server` 自签证书在回环接口生成，不含真实业务流量

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。本仓库为开放层项目，接受 PR 无需签署 CLA；**请勿在 PR 中附带标准原文/扫描件**。

## 许可

[GPL-2.0](LICENSE)（GPL-2.0-or-later，与 Wireshark 上游路线保持一致）。

---

# gmshark — TLCP (Chinese GM SSL) packet analysis for Wireshark & tcpdump

gmshark teaches Wireshark/tcpdump to parse TLCP (GB/T 38636, the Chinese GM SSL protocol with SM2/SM3/SM4 and dual certificates). Stock Wireshark does not recognize TLCP at all; the only existing solution is a closed-source vendor fork.

Roadmap: Lua dissector (works with old Wireshark 2.6+ shipped in Chinese gov OSes) → SM2 keylog decryption → C dissector + tcpdump printer → upstream.

Usage: `tshark -X lua_script:dissector/tlcp.lua -r sample.pcap` — or drop `dissector/tlcp.lua` into your Wireshark plugins directory. Generate your own test captures with `samples/gen-samples.sh` (requires [Tongsuo](https://tongsuo.net)).

This is a **debugging/testing tool**, not a certified commercial cryptography product, and is **not affiliated with** the Wireshark Foundation or the tcpdump project. It contains no standard text excerpts. Licensed under GPL-2.0-or-later.
