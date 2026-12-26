<!-- Copyright (c) 2026 Nelaric Contributors -->

[English](ValidationResponsibility.md) | 简体中文

# 接口契约与检查责任

对同一调用链中同一对象、同一状态下的同一条件，指定一个检查责任方。跨越信任边界、状态发生变化或先前保证失效时重新检查，并写明原因。多个操作依赖同一保证时，优先让类型承载这个保证。

## 四种检查责任

| 责任 | CLI 示例 | 调用方可依赖的结果 |
| --- | --- | --- |
| 自行检查 | [ArgumentParser::Parse](../../ProtoLens/src/app/cli/ArgumentParser.cpp) 拒绝 `--=x` | 失败返回 `std::nullopt`，程序在分派前结束 |
| 委托检查 | [TypedCommand](../../ProtoLens/src/app/cli/TypedCommand.cppm) 调用 `ArgumentBinder::Bind` | 执行前已绑定用户提供的字段 |
| 依赖既有保证 | [ParsedInstruction::Tokens](../../ProtoLens/src/app/cli/ArgumentParser.cppm) 返回分类后的词元 | 调用者须保持指令对象和原始文本有效 |
| 专门验证 | 字段间有约束时，选项类型提供 `IsValid()` | 正常执行时字段组合有效，帮助路径跳过该检查 |

区分调用者必须满足的前提和接口负责接收并报告的无效值。调用者可以向解析器传入格式错误的文本，同时必须保证底层字符在结果借用期间有效。解析器检查词法，绑定器知道哪些选项需要值，具体操作接收验证过的选项。

## 契约字段

`@pre` 写调用者义务，`@assumes` 写已建立的保证，`@validation` 写本地或委托的检查，委托时指明目标。`@invariant` 写类型不变量，`@post` 写完成后的保证，`@failure` 写拒绝方式和失败后状态，`@throws` 写异常。外部写入和回调用 `@sideeffects`，视图和既有保证失效用 `@invalidates`。项目自定义标签见 [Doxyfile](../../Doxyfile)。

截取数据前先检查长度。缓冲区大小为 `size` 时，先确认 `offset <= size`，再判断 `length <= size - offset`。说明末尾是否允许空切片。只有底层存储和相关边界持续有效，调用方才能继续依赖检查结果。

## 失败与测试

[CommandChain](../../ProtoLens/src/app/cli/CommandChain.cpp) 仅在 `Pass` 时把原请求交给下一个处理器。匹配后绑定失败以 `Discarded` 结束。`Handled` 持有 `Result<void>`，即使已经输出部分结果也终止分派。应用统一报告一次执行错误。[Application::Run](../../ProtoLens/src/app/Application.cpp) 将成功映射为 0、执行或流错误映射为 1、无效指令映射为 2。测试时分别核对退出码、两个输出流和其他操作是否执行。再调用一次，验证上次的状态没有泄漏。

[接口文档](HeaderDocumentation.zh-CN.md) · [编码规范](README.zh-CN.md)
