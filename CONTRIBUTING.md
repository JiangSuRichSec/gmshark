# 贡献指南

感谢参与 gmshark！

## 提交 PR 前

1. 样本流量只能来自 `samples/gen-samples.sh` 自签生成，**不接受真实业务抓包**
2. **不要提交 GB/T、GM/T 标准文本原文、扫描件或大段引用**（版权红线）——协议实现请基于自己的理解转写，笔记写入 `docs/` 时同样遵守
3. 改动 dissector 后请跑测试：`./tests/run-tests.sh`（需要 tshark 与样本 pcap）
4. Lua 代码保持 Wireshark 2.6+ API 兼容（统信/麒麟老版本是我们的目标用户）

## CLA 说明

本仓库是**开放层项目**（Lua dissector / 脚本 / 文档），接受 PR 无需签署 CLA。
商业核心组件（gmputty core、浏览器 patch 集）在各自仓库另行管理。

## 行为准则

对事不对人，讨论基于标准与实验数据。
