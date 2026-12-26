<!-- Copyright (c) 2026 Nelaric Contributors -->

[English](Development.md) | 简体中文

# ProtoLens 开发指南

## 仓库结构

用 [ProtoLens/](../ProtoLens/) 作为 mcpp 工作区。应用源码放在 `src/`，测试和测试包放在 `tests/`。项目脚本、清单、锁文件、缓存和构建产物都留在工作区内。仓库级文档、GitHub 配置和质量工具放在仓库层级。[Scripts/](../Scripts/) 仅用于 CI、格式化和仓库质量检查。

## 构建和测试

在 Windows 上安装 Visual Studio，包含 MSVC、标准库模块和 Windows SDK。安装 [CI](../.github/workflows/ci.yml) 指定的 [mcpp 2026.12.18.1](https://github.com/mcpp-community/mcpp/releases/tag/v2026.12.18.1)，保留 `registry/` 目录，将 `bin/` 加入 `PATH`。从仓库根目录运行以下命令。

```sh
cd ProtoLens
mcpp build
mcpp test --locked
```

应用依赖写入 [mcpp.toml](../ProtoLens/mcpp.toml)。主动调整依赖时运行 `mcpp test`，审阅并提交对应的 [mcpp.lock](../ProtoLens/mcpp.lock)。测试辅助包放在开发依赖中，可参考[进程测试包](../ProtoLens/tests/process/mcpp.toml)。

每项新行为都应有自动化测试。[CliTests.cpp](../ProtoLens/tests/CliTests.cpp) 覆盖解析、绑定、分派和重复调用。[CliProcess.cpp](../ProtoLens/tests/CliProcess.cpp) 验证真实进程收到的参数边界、退出码和两个输出流。覆盖正常输入、无效输入和相关失败路径，检查拒绝请求后是否有意外副作用。

## 本地检查与审阅

回到仓库根目录运行相关的[质量检查](../.github/workflows/quality.yml)。先运行 `python Scripts/check_text.py` 和 `python Scripts/CI/check_repository.py copyright`。C++ 变更检查格式、公开声明、Doxygen 风格、接口文档和 API 生成。修改质量脚本时运行 Ruff 和 Python 单元测试。修改工作流时运行 actionlint。

[CI](../.github/workflows/ci.yml) 汇总 Windows 构建、测试和 [Quality](../.github/workflows/quality.yml) 的结果。PR 还会核对候选合并提交、来源分支、PR 和提交标题。命名示例见[贡献指南](../CONTRIBUTING.zh-CN.md)。

## 编码与文档

遵循[编码规范](CodingStandards/README.zh-CN.md)。面向用户的操作放在 README，设计决策放在相关模块附近。注明哪些命令已可用、哪些仅用于测试、哪些仍在规划。修改操作流程时从指定目录验证示例，有双语版本的文档同步更新。
