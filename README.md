<!-- Copyright (c) 2026 Nelaric Contributors -->

<p align="center">
  <img src="Docs/Asset/logo.png?v=5a63d27d" width="160" alt="ProtoLens Logo">
</p>

<h1 align="center">ProtoLens</h1>

<p align="center">
  <a href="https://github.com/Nelaric/ProtoLens/custom-properties">
    <img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.github.com%2Frepos%2FNelaric%2FProtoLens&amp;query=%24.custom_properties.nelaric_version&amp;prefix=v&amp;label=version&amp;color=blue" alt="版本">
  </a>
</p>

<p align="center">面向未知二进制网络协议的 AI 辅助逆向分析工具</p>

拿到一组没有格式说明的二进制报文，怎样判断消息从哪里开始、在哪里结束？哪些字节记录了长度，哪些可能表示消息类型？ProtoLens 的目标是让 AI 对照多条报文提出假设，标出支持或反驳每种假设的字节，帮助分析者选择下一条值得采集的样本。

**项目状态**　ProtoLens 尚未发布。命令行可以从原始二进制流推断报文边界、类型和报文间的关联，也能检测周期性标识符、校验和及嵌套子消息。AI 辅助分析仍在开发中。

## 如何判断长度字段占几个字节？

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

最值得找的是一条载荷恰好为 256 字节、消息头格式相同的报文。如果第 2、3 个字节是 `00 01`，按小端序读取就得到 256。这个样本支持双字节长度的假设，也排除了单靠第 2 个字节直接记录载荷字节数的解释。

## 快速开始

Windows 上使用 [mcpp 2026.12.18.1](https://github.com/mcpp-community/mcpp/releases/tag/v2026.12.18.1) 和 Visual Studio 的“使用 C++ 的桌面开发”工作负载，包含 MSVC、标准库模块及 Windows SDK。解压 Windows x64 发行包，保留其中的 `registry/`，将 `bin/` 加入用户 `PATH`。首次构建需要联网下载工具和依赖。

```sh
cd ProtoLens
mcpp --version
mcpp build
mcpp test
```

`mcpp test` 先构建程序，再运行内存测试和真实进程测试。CI 使用 `mcpp test --locked` 检查应用依赖的解析结果。发布构建使用 `mcpp build --release`。

### 命令行

在 `ProtoLens/` 工程目录运行以下命令。

```sh
mcpp run -q -- --help
mcpp run -q -- --version
mcpp run -q -- help message boundary
mcpp run -q -- help message periodic
mcpp run -q -- help message checksum
mcpp run -q -- help message type
mcpp run -q -- help message relation
```

无参数、`help`、`-h` 和 `--help` 均显示帮助。`version`、`-V` 和 `--version` 均输出 `ProtoLens v0.3.1`。

全局选项 `-j N` 或 `--threads N` 设置所有任务共享的工作线程总数。也可写成 `-j8` 或 `--threads=8`。每次调用只能指定一次，取值为正整数。默认将逻辑处理器数乘以 0.9 后向下取整，至少使用 1 个工作线程。例如，32 个逻辑处理器默认使用 28 个工作线程。

线程选项可以放在完整命令路径之前或之后。例如，`-j8 message boundary stream.bin` 和 `message boundary stream.bin -j8` 等价。帮助和版本命令只校验选项，不启动工作线程。

成功时退出码为 `0`，命令执行失败时为 `1`。无效指令静默返回 `2`，不写入标准输出或标准错误。

### 推断消息边界

在 `ProtoLens/` 目录用 PowerShell 把上面的三条消息按顺序写入临时文件，再分析这 19 个字节。

```powershell
$sample = New-TemporaryFile
try {
    $bytes = [byte[]](
        0x01, 0x03, 0x00, 0x41, 0x42, 0x43,
        0x01, 0x05, 0x00, 0x48, 0x45, 0x4C, 0x4C, 0x4F,
        0x02, 0x02, 0x00, 0xFF, 0x00
    )
    [System.IO.File]::WriteAllBytes($sample.FullName, $bytes)
    mcpp run -q -- message boundary $sample.FullName
} finally {
    Remove-Item -LiteralPath $sample.FullName
}
```

排在首位的假设将输入分成三条消息，字节区间分别为 `[0, 6)`、`[6, 14)` 和 `[14, 19)`。偏移从 0 开始，区间不含右端点。

在每条消息的偏移 1 处，读取单字节整数（`UINT8`）或双字节小端整数（`UINT16_LE`），再加上 3 字节的头部，都会得到相同的消息长度。报告将两条规则归到同一组。仅凭这三条消息，证据仍然较弱（`WEAK`）。报告建议用字段值为 256 的消息区分这两种解释。

分析自己的二进制文件时，将 `stream.bin` 换成文件路径。默认在终端显示文本，用 `--format=json` 可输出结构化报告。`-o` 默认新建 JSON 文件，目标已存在时会报错并保留原文件。

```sh
mcpp run -q -- message boundary stream.bin --format=json
mcpp run -q -- message boundary stream.bin -o report.json
```

`--max-period` 只限制定长搜索的最大周期，单位为字节，默认值为 `4096`，可取 `2` 到 `65536`。报告含有原始字节预览，分享前请检查样本是否已脱敏。

### 怎样阅读边界报告

每次调用都会尝试适用的规则。完整记录使用原始文件中的左闭右开区间。开头和末尾未能解释的字节分别保留在 `prefix` 和 `suffix` 中。报告将分析范围、起点和每一个完整终点都相同的解释放在同一组，分别列出各自的证据。

| 规则 | 如何解释边界 |
| --- | --- |
| `FIXED_LENGTH` | 相邻起点之间的距离固定。周期可能得到支持，起始位置仍有歧义 |
| `LENGTH_FIELD` | 从头部读取 1、2 或 4 字节无符号整数，按单位和有符号调整量计算长度 |
| `VARINT` | 读取规范的无符号 ULEB128，最多 5 字节、32 位。长度可从报文起点或实际字段末尾算起 |
| `DELIMITER` | 消费最左侧的完整分隔符，允许空载荷。分隔符计入原始报文长度 |
| `MARKER` | 根据消息头、尾或首尾配对切分。只有头部时，最后一个头部之后的内容可能仍未完整 |
| `ESCAPED_LENGTH` | 长度字段给出逻辑长度，载荷中的前缀转义、重复字节或固定替换对占用额外的原始字节 |

向上例补充字段值为 128 的报文还有助于区分单字节整数和 ULEB128。后者将 128 编码为 `80 01`，计算从字段末尾开始的长度时要跨过两个字节。

#### 嵌套消息与原始偏移

下面的样本假设消息头为 `AA 55`，消息尾为 `0D 0A`，两者之间是 ULEB128 逻辑载荷长度和若干子消息。每条子消息以单字节载荷长度开始。`7D 5E` 表示一个逻辑字节，仅从长度关系还无法还原这个字节的具体值。

```text
AA 55 06 02 41 7D 5E 02 42 43 0D 0A
AA 55 05 01 44 02 45 46 0D 0A
```

第一条父消息的 6 字节逻辑载荷占用 7 个原始字节。两条子消息在文件中的范围为 `[3,7)` 和 `[7,10)`。第二条父消息重新开始解析，子消息为 `[15,17)` 和 `[17,20)`。这两行用于说明坐标，自动推断需要更多重复样本。完整的组合样本见[边界集成测试](ProtoLens/tests/BoundaryIntegrationTests.cpp)。

JSON 的 `hypotheses[].nested_structures` 通过 `parent_rule_id` 关联到当前假设中的规则。每层独立计算载荷覆盖率，子区间不重复计入文件覆盖率。解析器保留转义前后的坐标映射。未知字节可参与长度计数，不能用作已识别的内部字段或标记。

#### 证据与搜索范围

`WEAK` 表示证据有限，`SUPPORTED` 和 `STRONG` 表示得到了更充分的支持。覆盖整个文件也可能只是巧合。报告中的 `ambiguities` 和 `suggestions` 说明如何进一步区分解释，`counterexamples` 和 `divergences` 保存被否定的预测或首次不同的终点。

候选发现对不足 512 字节的输入使用整个样本，更长的输入使用约前四分之三，最多 1 MiB。用来提名规则的字节不重复计入该规则的独立验证。模式搜索宽度为 1 到 8 字节。每层最多选择 3 组父假设，最多向下分析 2 层子消息，采集和重放父消息受数量及字节预算约束。查看 `search` 中各方法的 `truncated`、`limits` 以及 `discovery.patterns.truncated` 可以了解哪些搜索受到限制。

### 检测周期性标识符和校验和

在工程目录 `ProtoLens/` 直接运行检测。只有按实际时间分析时才需要 `--context` 中的 `timestamp_ns`。

```sh
mcpp run -q -- message periodic stream.bin
mcpp run -q -- message periodic stream.bin --context capture.jsonl -o periods.json
mcpp run -q -- message checksum stream.bin
mcpp run -q -- message checksum stream.bin --validate second.bin --format=json
```

- [周期检测](Docs/Modules/Message/README.zh-CN.md#周期性标识符检测) 分别验证原始字节标记、记录顺序和时间间隔。`A B A C` 循环的整体周期为 4，A 的出现周期为 2。计数器的掩码也能产生稳定周期，`PERIOD_IDENTIFIED` 只确认规律。
- [校验和检测](Docs/Modules/Message/README.zh-CN.md#校验和检测) 复算 33 种固定配置，报告存储位置、字节序、覆盖范围、歧义和反例。整段异或为零时，多个字节都可能从其余字节推得。`CONSTRAINT_IDENTIFIED` 保留这种位置不确定性。

### 推断报文类型和关联

五个 `message` 子命令都直接读取原始二进制文件。运行 `type` 会自动推断边界并检查周期和校验和，运行 `relation` 还会在同一次调用中建立候选类型。无需保存或传入前一步的报告。

```sh
mcpp run -q -- message type stream.bin
mcpp run -q -- message relation stream.bin
mcpp run -q -- -j4 message type stream.bin --format=json
mcpp run -q -- message type stream.bin --validate second.bin --context capture.jsonl
mcpp run -q -- message relation stream.bin -o relations.json
```

四项后续分析共用 `boundary` 的 `--max-period`、`--format` 和 `-o` 约定。`--max-period` 以字节为单位，控制定长边界和原始标记搜索。可重复使用 `--validate` 用其他文件复核主文件冻结的规则，用 `--context` 提供会话、来源和子区域。默认不写文件。报告可能包含原始报文、采集标签、类型值和关联键，分享前请检查内容。

先看 `conclusion` 和 `search.status`。类型分析可以明确返回 `NO_TYPE_EVIDENCE`。搜索受限时，`SEARCH_INCOMPLETE` 与当前证据结论并列。查看 [类型判别和验证说明](Docs/Modules/Message/README.zh-CN.md#类型判别)，可以追踪字段依赖、层级分组、结构差异、置换检验、类型转换和候选淘汰原因。

#### Agent 如何复验一条类型假设

先保存一次分析，读取精简 JSON 中的分组和规则编号。下面的 `T001` 和 `R001` 是示例，实际使用时请从当前快照取值。

```sh
mcpp run -q -- message type stream.bin --format=agent --save-run first.plrun
mcpp run -q -- message type --from-run first.plrun --evidence T001 --format=agent
mcpp run -q -- message type --from-run first.plrun --counterexamples R001 --format=agent
mcpp run -q -- message type stream.bin --from-run first.plrun --selector "10:u8,15:u8" --format=agent
mcpp run -q -- message type stream.bin --from-run first.plrun --region "28:end" --format=agent
mcpp run -q -- message type stream.bin --from-run first.plrun --verify T001 --validate second.bin --save-run next.plrun --format=agent
mcpp run -q -- message relation stream.bin --from-run next.plrun --type-hypothesis T001 --format=json
```

`--selector` 直接评估指定字段。`--verify` 使用指定快照的冻结规则和原始统计校正。查询详情可以离线执行，复验则需要提供主文件并核对内容。快照可能包含原始样例和会话信息。更多说明见[Agent 多轮类型分析](Docs/Modules/Message/README.zh-CN.md#agent-多轮类型分析)。

#### Agent 如何追踪和复验关联

```sh
mcpp run -q -- message relation stream.bin --save-run links.plrun --format=agent
mcpp run -q -- message relation --from-run links.plrun --evidence L001 --format=agent
mcpp run -q -- message relation --from-run links.plrun --conflicts L001 --format=agent
mcpp run -q -- message relation stream.bin --from-run links.plrun --trace L001 --record F001:S001:105 --format=agent
mcpp run -q -- message relation stream.bin --from-run links.plrun --verify L001 --validate second.bin --save-run checked.plrun --format=agent
mcpp run -q -- message relation --from-run checked.plrun --graph --format=json
```

用当前快照中的关系和记录编号替换示例编号。分别查看关联结论 `relation_conclusion`、类型结论 `type_conclusion` 和搜索状态 `search_status`。可以通过 `--kind`、`--source-key`、`--target-key` 和 `--window` 定向验证，使用 `--compare` 比较具体配对。详见[Agent 多轮关联分析](Docs/Modules/Message/README.zh-CN.md#agent-多轮关联分析)。

#### 为什么相邻报文不一定配对

以下示例在 PowerShell 中生成四条交错出现的虚构报文。每行一条，首字节的相对偏移为 0。

```powershell
$sample = New-TemporaryFile
try {
    $bytes = [byte[]](
        0xAA, 0x55, 0x03, 0x10, 0x31, 0xF1,
        0xAA, 0x55, 0x04, 0x10, 0x32, 0xF2, 0x64,
        0xAA, 0x55, 0x03, 0x90, 0x32, 0x00,
        0xAA, 0x55, 0x04, 0x90, 0x31, 0x01, 0x65
    )
    [System.IO.File]::WriteAllBytes($sample.FullName, $bytes)
    mcpp run -q -- message type $sample.FullName
    mcpp run -q -- message relation $sample.FullName
} finally {
    Remove-Item -LiteralPath $sample.FullName
}
```

首选切分下，偏移 3 的 `10` 和 `90` 将报文分为两组。这个字节的最高位和偏移 5 的高半字节也能得到相同分组。查看类型报告的 `rules` 可以比较这些解释。类型编号只在所属假设内有效。

| 来源范围 | 目标范围 | 偏移 4 的相同字节 | 相隔报文序号 |
| --- | --- | --- | ---: |
| `[0,6)` | `[19,26)` | `31` | 3 |
| `[6,13)` | `[13,19)` | `32` | 1 |

`FIELD_MATCH` 记录字段之间的匹配，`PAIR` 要求两边都只有一个可选实例。同一个键同时对应多条报文时会报告歧义。文件顺序本身无法确定通信方向、时延、请求与响应的业务角色。

这四条报文都用于发现候选，证据为 `WEAK`。查看 JSON 时应分别检查 `discovery` 和 `validation`。留出样本为零表示还没有独立验证。建议继续采集多个同时进行的交互，让关联键、类型值和完成顺序分别变化。

更多说明见[报文分析模块](Docs/Modules/Message/README.zh-CN.md)，包含嵌套范围、对照方法、证据等级、搜索预算和报告引用规则。

## 开发环境

用 CLion 打开包含 [mcpp.toml](ProtoLens/mcpp.toml) 的 [ProtoLens/](ProtoLens/) 子目录。源码、测试、依赖清单和构建产物都在这个工程目录内。

命名模块使用 `.cppm` 声明接口，模板和内联函数的定义保留在接口中。需要独立实现时使用同名 `.cpp` 文件。

[main.cpp](ProtoLens/src/main.cpp) 用 `ProcessArguments` 跳过程序名，构造 `protolens::application::Application` 并调用唯一的 `Run(args)`。[Application.cpp](ProtoLens/src/app/Application.cpp) 解析参数，调用 [CommandChain](ProtoLens/src/app/cli/CommandChain.cpp) 分派命令，并返回退出码。[Cli.cppm](ProtoLens/src/app/cli/Cli.cppm) 汇总 CLI 模块的公开接口。

新增命令时可参阅[命令行模块设计](Docs/Modules/CLI/README.zh-CN.md)和[命令注册测试](ProtoLens/tests/CliTests.cpp)。`inspect`、`inspect schema`、`export` 和 `show` 只在测试中登记。

### 任务执行

使用 `import protolens.analysis;` 导入[任务执行接口](ProtoLens/src/analysis/AnalysisEngine.cppm)。业务任务继承 [`protolens::Task`](ProtoLens/src/core/Task.cppm)，在 `Execute` 中执行计算并返回 `Result<void>`。耗时操作应在分块之间检查停止请求。

1. 用 `TaskPlan::AddTask` 或 `EmplaceTask` 添加任务。将前置任务返回的 `TaskHandle` 传给后续任务，句柄只在原计划中有效。
2. 在命令执行阶段调用 `context.Engine().Submit(std::move(plan))`，取得独立的 `AnalysisSession`。可以连续提交多个计划，再分别等待结果。应用首次需要执行任务时创建线程池，后续调用在线程数相同时复用它。
3. 在调用线程上用 `std::move(session).Get()` 等待本次任务图结束。计划拥有任务对象，借用的输入和输出须保持有效直到会话结束。可通过 `session.StopSource().request_stop()` 请求取消。直接销毁未完成的会话也会请求取消并等待任务退出。

[任务测试](ProtoLens/tests/TaskTests.cpp)演示了依赖汇合、并发提交、错误传播和取消。工作线程不应等待同一线程池内的其他任务。

### CLion

安装 [mcpp](https://plugins.jetbrains.com/plugin/35632-mcpp) 和 [C++ Modules Language Server](https://plugins.jetbrains.com/plugin/35609) 插件。在 `ProtoLens/` 子目录执行以下命令，让 CLion 的代码分析使用 mcpp 解析出的编译参数。

```sh
mcpp emit build-database --spec compile-commands -o compile_commands.json
```

用 CLion 打开 `ProtoLens/compile_commands.json`，选择作为项目打开。新增或移除源文件、调整依赖或更换工具链后，重新执行上面的命令并重载编译数据库。生成的文件包含本机绝对路径，Git 已忽略它。

保留 CLion 的代码检查。如果之前选过仅使用 mcppls，可在 **Tools → mcppls** 中恢复当前项目的 CLion 引擎。若个别文件仍缺少检查，请在编辑器右上角的检查控件中确认文件没有被排除，且高亮级别为全部问题。

[ProtoLens](ProtoLens/.run/ProtoLens.run.xml) 配置会先编译，再运行或调试程序。只编译时，选择 [ProtoLens Build](ProtoLens/.run/ProtoLens%20Build.run.xml) 并点击运行。两个配置都使用 CLion 当前打开的工程目录。

Windows 上使用 Visual Studio 默认工具链和随 CLion 提供的 LLDB。mcpp 默认使用 `dev` 配置，链接器生成 PDB。可在 [main.cpp](ProtoLens/src/main.cpp) 的 `main` 函数里设置断点验证。

本机验证使用 mcpp 插件 1.6.0 和语言服务插件 0.25.1。mcpp 2026.12.24.1 在编译数据库中用 `-isystem` 表示依赖头文件目录。该语言服务版本处理 MSVC 参数时会漏掉这个目录，导致 [Process.cpp](ProtoLens/tests/process/src/Process.cpp) 中的 `reproc/run.h` 无法解析。项目和 CI 目前使用 2026.12.18.1，相关修复见 [mcppls #111](https://github.com/Sunrisepeak/mcpp-language-server/pull/111)。

## 管理依赖

在 [ProtoLens/mcpp.toml](ProtoLens/mcpp.toml) 的 `[dependencies]` 中声明应用依赖。进程测试通过 `[dev-dependencies]` 引用本地包 [tests/process](ProtoLens/tests/process/mcpp.toml)，将 reproc 限定在测试中。随清单提交 [ProtoLens/mcpp.lock](ProtoLens/mcpp.lock)，它只记录应用依赖。Git 会忽略 `ProtoLens/target/` 和 `ProtoLens/.mcpp/`。

应用代码通过 `import protolens.third_party;` 导入[第三方库模块](ProtoLens/src/third_party/ThirdParty.cppm)，也可以单独导入 `protolens.third_party.taskflow`。[Taskflow 4.1.0 封装](ProtoLens/src/third_party/taskflow/Taskflow.cppm)提供 `protolens::third_party::taskflow` 命名空间。用 `TaskGraph::AddTask` 添加任务，可将同一张图中已有的任务指定为前置依赖。`Executor::Run` 等待任务图执行结束，并将任务异常传回调用线程。`Executor::Submit` 返回 `std::future<void>`，调用方须保持任务图及其引用的数据有效直到执行结束。多个任务汇合和重复执行的示例见 [TaskflowTests.cpp](ProtoLens/tests/TaskflowTests.cpp)。

## 代码质量检查

默认分支的必需检查为 GitHub Actions 上报的 `CI Result`。Windows 构建和 CLI 测试、`Quality` 工作流都成功时，汇总检查才通过。

[CI](.github/workflows/ci.yml) 在 PR 创建、更新提交、重新打开或编辑时运行 Windows 构建、CLI 测试和 [Quality](.github/workflows/quality.yml)，也可以在 GitHub Actions 中手动运行。PR 会核对合并提交、标题、来源分支和提交标题。例如，分支可命名为 `ci/check-format`，PR 和提交标题可写成 `ci: check source formatting`。完整前缀见 [命名规则](Scripts/check_git_naming.py)。

C++ 使用 4 个空格缩进。仓库文本统一用 LF 换行，C++ 和 Markdown 保存为带 BOM 的 UTF-8，脚本和配置保存为无 BOM 的 UTF-8。PR 对变更文件检查版权头和接口文档增量，覆盖 `.cppm` 模块接口。手动运行和以下本地命令会检查全部项目文件，自动跳过 Git 忽略的构建产物和依赖。

在仓库根目录使用 Python 3.12 运行以下命令。文档生成和工作流检查还需要将 Doxygen 1.18.0 与 actionlint 1.7.12 加入 `PATH`。

```sh
python -m pip install clang-format==18.1.8 ruff==0.11.13
python Scripts/check_format.py
python Scripts/check_text.py
python Scripts/CI/check_repository.py copyright
python Scripts/check_public_docs.py
python Scripts/check_doxygen_style.py
python Scripts/check_header_docs.py
python Scripts/run_doxygen.py
actionlint -shellcheck= -pyflakes=
python Scripts/CI/check_repository.py configuration
ruff check --config ruff.toml .
python Scripts/CI/check_repository.py python
python -m unittest discover -s Scripts -p 'test_*.py'
```

API 文档生成在 `.tools/api-docs/html/`。质量检查移植自 [UnrealModFramework](https://github.com/Nelaric/UnrealModFramework/tree/ea5c98f98dc16a47beb1f874a41b61413392bd8b)。

## 参与贡献

提交改动前请阅读[贡献指南](CONTRIBUTING.zh-CN.md)、[开发指南](Docs/Development.zh-CN.md)和[编码规范](Docs/CodingStandards/README.zh-CN.md)。报告缺陷、建议功能或反馈文档问题时，可在 [Issue 表单](https://github.com/Nelaric/ProtoLens/issues/new/choose)中选择对应类型。

贡献指南、编码规范和 GitHub 模板改编自 [UnrealModFramework](https://github.com/Nelaric/UnrealModFramework/tree/772a40106563fe0ffc192035c54fe616b866bb7d)。

## 许可证

ProtoLens 采用 [Apache 许可证 2.0](LICENSE)。
