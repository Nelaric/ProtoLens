<!-- Copyright (c) 2026 Nelaric Contributors -->

[English](HeaderDocumentation.md) | 简体中文

# 模块接口与头文件文档

适用于 `ProtoLens/src/` 和 `ProtoLens/tests/` 下项目自有的 `.cppm` 与头文件。版权行之后、首条指令或声明之前写 `@file` 和有实际内容的 `@brief`。实现文件沿用相同文件头。特殊依赖关系用 `@details` 说明。

在声明处记录类型、别名、概念、字段、枚举值和可调用对象，覆盖接口中的私有细节。导出声明和跨模块声明要让调用者据此安全使用接口。私有成员通常只需说明用途和生命周期。前向声明和重复声明可引用权威契约。契约完全一致时可用 `@copydoc`。重载的差异和新增保证单独写明。生成声明在源模板中维护，第三方代码保留上游原文。

## Doxygen 语法

- 简短说明用单行 `///`。多行使用前置 `/** ... */`，续行以星号开头。每段以 `@` 标签开头，每个标签另起一行。每行正文含标签最多 75 个字符。
- `///<` 仅用于变量或枚举值后最多 25 个字符的简注。同一枚举内的行尾注释对齐斜杠。任一枚举值需要前置注释时，整组统一前置。
- 用 `@brief` 概括行为。`@param` 和 `@tparam` 逐一对应声明中的具名参数，按需注明输出或输入输出方向。有返回值时写 `@return` 或逐项写 `@retval`。异常用 `@throws` 说明。每个字段都应提供实际信息。
- 公开方法集中在首个公开区段，随后按访问权限放置实现细节。每个重载都在声明处记录契约。

下面的示例来自 [ArgumentParser.cppm](../../ProtoLens/src/app/cli/ArgumentParser.cppm)。

```cpp
/**
 * @brief Borrow the ordered token sequence for synchronous dispatch.
 * @validation None. Parse has classified each argument once.
 * @return A read-only span valid while the instruction and text are
 * stable.
 */
[[nodiscard]] std::span<const Token> Tokens() const;
```

## 检查范围

[公开文档检查](../../Scripts/check_public_docs.py)核对应用接口的文件注释、公开区段和方法注释。[Doxygen 风格检查](../../Scripts/check_doxygen_style.py)核对注释语法。[接口文档检查](../../Scripts/check_header_docs.py)检查应用和测试接口的文件摘要、空字段和 Doxygen XML 可识别的签名。PR 与基线比较这些问题，本地省略基线参数可全量检查。[API 生成脚本](../../Scripts/run_doxygen.py)处理应用接口。审阅者沿调用链确认所有权、失败语义和描述准确性。

[接口契约与检查责任](ValidationResponsibility.zh-CN.md) · [编码规范](README.zh-CN.md)
