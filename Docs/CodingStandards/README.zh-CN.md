<!-- Copyright (c) 2026 Nelaric Contributors -->

[English](README.md) | 简体中文

# 编码规范

ProtoLens 使用 C++23 命名模块和标准库。新代码沿用相邻实现的风格。约定优于配置，只有默认约定无法满足具体需求时才增加配置。首次发布前，仅在用户明确要求时做兼容性处理。

## 模块与命名

相关声明放进以大驼峰命名的 `.cppm`，模板和内联定义跟随声明。需要独立实现时使用同名 `.cpp`。直接导入所依赖的模块，只导出调用方需要的声明。用 `export import` 汇总公共入口，参见 [Cli.cppm](../../ProtoLens/src/app/cli/Cli.cppm)。第三方头文件尽量隔离在实现单元的全局模块片段中，参见 [Process.cpp](../../ProtoLens/tests/process/src/Process.cpp)。

| 对象 | 约定 | 示例 |
| --- | --- | --- |
| 模块和命名空间的各级名称 | 小写，单词间用下划线 | `protolens.cli.argument_parser`、`protolens::cli` |
| 类型、别名、函数、枚举值 | 大驼峰 | `ArgumentParser`、`Tokens`、`Parse`、`LongOption` |
| 类型模板参数 | T 后接角色名 | `TOptions` |
| 形参、局部变量、公开数据成员 | 小驼峰 | `helpText`、`inlineValue` |
| 私有数据成员 | 小驼峰加尾下划线 | `args_`、`rootHelp_` |

## 显式类型与 `auto`

C++ 声明默认写出类型。只有语法要求使用 `auto`，或必须依赖类型推导且无法直接写出所需类型时，才使用 `auto`。类型名较长、初始化表达式已能看出类型或代码位于模板中，都不足以构成例外。模板中能用具名类型参数（如 `TOptions`）时，直接写出该参数。

例如，遍历命令行参数时写 `for (const std::string_view arg : args_)`。结构化绑定在 C++23 中要求使用 `auto`，可写 `const auto [next, error] = std::from_chars(text.data(), end, parsed);`。直接保存 lambda 表达式的匿名闭包对象时也可以使用 `auto`。

## 实现与格式

一个函数内保持相近的抽象层次。无效情况尽早返回。嵌套表达式会掩盖执行顺序时，给中间结果命名。优先使用值类型和 RAII。只读操作使用 `const`，需要阻止隐式转换的构造函数使用 `explicit`，忽略结果会漏掉决策时使用 `[[nodiscard]]`。借用视图要说明底层存储的生命周期。每次调用独立持有可变状态。

按 [clang-format 配置](../../.clang-format)使用 4 个空格缩进、Allman 大括号和 120 列行宽。命名空间主体顶格，指针与引用符号靠左。公开接口集中放在私有细节之前。Python 遵循 [ruff.toml](../../ruff.toml)，函数和变量用小写下划线命名，常量用大写下划线命名。仓库检查脚本应能独立于应用运行。

## 接口与资源

用类型表达合法状态。像 `CommandResult` 一样，用 `std::variant` 区分需要继续分派、拒绝和已处理的结果。只需表达有值或无值时使用 `std::optional`。以 `Token::inlineValue` 为例，`--key` 没有内联值，`--key=` 则有一个空值。调用方需要保留这一区别。

单一所有权转移用 `std::unique_ptr`，同步借用连续数据用 `std::span`，借用文本用 `std::string_view`。需要跨调用保留数据时，由接收方持有副本或明确接管所有权。引入并发前，先用代表性输入测量耗时，说明任务结束前谁持有输入和结果。

## 注释与审阅

- [源代码注释](../Development/SourceComments.zh-CN.md)说明在何处记录设计和实现原因。
- [模块接口与头文件文档](HeaderDocumentation.zh-CN.md)说明声明覆盖范围和 Doxygen 格式。
- [接口契约与检查责任](ValidationResponsibility.zh-CN.md)说明调用条件、错误处理和副作用。

文件使用 LF 换行，末尾留换行符。Markdown 和 C++ 使用带 BOM 的 UTF-8，脚本和配置使用无 BOM 的 UTF-8。遵循 [.editorconfig](../../.editorconfig)。支持注释的项目文件在首行用对应语法写 Nelaric Contributors 版权声明，有 shebang 时紧跟其后。保留已有署名。

[开发指南](../Development.zh-CN.md) · [贡献指南](../../CONTRIBUTING.zh-CN.md)
