<!-- Copyright (c) 2026 Nelaric Contributors -->

[English](CONTRIBUTING.md) | 简体中文

# 贡献指南

欢迎参与 ProtoLens。先阅读[开发指南](Docs/Development.zh-CN.md)和[编码规范](Docs/CodingStandards/README.zh-CN.md)。修改命令时，可从 [CLI 模块入口](ProtoLens/src/app/cli/Cli.cppm) 和[命令测试](ProtoLens/tests/CliTests.cpp)了解现有行为。

## 反馈问题或提出改动

先搜索[已有 Issue](https://github.com/Nelaric/ProtoLens/issues)，再选择[缺陷报告、功能建议或文档问题](https://github.com/Nelaric/ProtoLens/issues/new/choose)。欢迎用中文或英文。小修复和文档勘误可以直接提 PR。

- 报告缺陷时给出提交版本、环境、工作目录、完整命令、预期和实际结果。命令行问题请分开记录标准输出、标准错误与退出码。用合成或脱敏的最小样本保留相关字节和参数边界。
- 提议功能时说明当前遇到的困难、希望执行的操作和可验证的结果。例如，分析长度字段时，给出能区分两种解释的样本，以及工具应如何展示不确定性。

## 分支与命名

每个分支聚焦一项改动。外部贡献者先 fork，从自己的分支向上游 `main` 提 PR。遵循[命名检查](Scripts/check_git_naming.py)。

- 分支使用 `<前缀>/<名称>`。名称由小写英文字母和数字组成，单词间用单个短横线，如 `fix/parse-empty-option`。
- 提交和 PR 标题使用 `<前缀>: <英文摘要>` 或 `<前缀>(<范围>): <英文摘要>`。范围以小写字母开头，后续可用小写字母、数字和短横线。冒号后空一格，摘要以小写英文动词开头，整行用可打印 ASCII。例如 `fix(cli): reject empty option names`。
- 可用前缀为 `feat`、`fix`、`docs`、`style`、`refactor`、`perf`、`test`、`build`、`ci`、`chore`、`revert`。同步主分支产生的双父提交可保留 `Merge branch 'main' into fix/parse-empty-option` 这类标题，末尾写实际来源分支名。

## 提交审阅

按[开发指南](Docs/Development.zh-CN.md)运行相关检查，同步修改受影响的接口注释、帮助文本、示例和测试。按 [PR 模板](.github/pull_request_template.md)说明问题、改动、关联 Issue、可观察影响、风险和验证结果。申请规范例外时写明条款、范围、原因和替代方案。遇到第三方代码问题，查清原因并修复，说明组件、影响、修复、验证结果和遗留项。

保留[许可和署名](LICENSE)。提交前检查变更列表，排除本机配置、缓存、构建产物、凭据和私人报文。最新提交须通过 **CI Result**，处理评审意见并满足适用的合并条件。
