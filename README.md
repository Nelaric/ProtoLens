<!-- Copyright (c) 2026 Nelaric Contributors -->

# ProtoLens

ProtoLens 是一款面向未知二进制网络协议的 AI 辅助逆向分析工具。

拿到一组没有格式说明的二进制报文时，怎样判断一条消息从哪里开始、在哪里结束？哪些字节表示长度，哪些可能是消息类型？ProtoLens 的目标是让 AI 从多条报文中提出候选解释，列出支持和反驳每种解释的样本，帮助分析者决定下一步该验证什么。

## 一个长度字段的例子

下面是三条虚构的消息，每行一条，字节以十六进制表示。

```text
01 03 00 41 42 43
01 05 00 48 45 4C 4C 4F
02 02 00 FF 00
```

假设前 3 个字节是消息头，后面的载荷分别有 3、5、2 个字节。每条消息的第 2 个字节都恰好等于载荷长度，但这组样本支持两种解释。

| 假设 | 对现有样本的解释 | 如何验证 |
| --- | --- | --- |
| 长度占 1 个字节 | 第 2 个字节表示长度，第 3 个字节是独立字段 | 单字节最多表示 255，检查更长的消息是否采用不同格式 |
| 长度占 2 个字节 | 第 2、3 个字节按小端序组成长度 | 载荷长度为 256 时，这两个字节应为 `00 01` |

再找一条相同格式、载荷长度已知为 256 字节的消息，就能区分这两种解释。让每个推断都能回到具体字节，并能用新样本检验，是 ProtoLens 的设计目标。

## 项目状态

ProtoLens 处于早期开发阶段，尚未发布。上面的例子用于说明分析思路，协议推断功能仍在开发中。

## 参与贡献

提交改动前请阅读[贡献指南](CONTRIBUTING.zh-CN.md)、[开发指南](Docs/Development.zh-CN.md)和[编码规范](Docs/CodingStandards/README.zh-CN.md)。报告缺陷、建议功能或反馈文档问题时，可在 [Issue 表单](https://github.com/Nelaric/ProtoLens/issues/new/choose)中选择对应类型。

贡献指南、编码规范和 GitHub 模板改编自 [UnrealModFramework](https://github.com/Nelaric/UnrealModFramework/tree/772a40106563fe0ffc192035c54fe616b866bb7d)。

## 许可证

ProtoLens 采用 [MIT 许可证](LICENSE)。
