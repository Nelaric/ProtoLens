<!-- Copyright (c) 2026 Nelaric Contributors -->

[English](README.md) | 简体中文

# 命令行模块设计

**一条指令只解析一次，最多执行一个命令。** 命令路径决定要处理的操作，选项描述请求，位置参数提供操作对象。只有命令词增加路径深度。

本文定义目标语法与分派规则。`file`、`convert`、`batch` 和相关选项仅用于演示层级，示例不代表可用命令清单。

## 命令树与路径深度

```text
ProtoLens [全局选项]
ProtoLens [全局选项] <命令> [子命令 ...] [选项及位置参数 ...] [-- 字面参数 ...]
```

以下命令树展示从根到三级命令的路径。

```text
ProtoLens
├── help
├── version
└── file
    └── convert
        └── batch
```

`ProtoLens` 是程序名，代表深度为 0 的根。`help` 和 `version` 是根下的内置命令，与一级业务命令处于同一层。路径深度等于连续匹配的命令词数。

| 层级 | 调用示例 | 选中的路径 | 解释 |
| --- | --- | --- | --- |
| 根级 | `ProtoLens` | 空路径 | 无参数时显示根帮助 |
| 一级内置 | `ProtoLens help file convert` | `help` | `file convert` 是帮助目标 |
| 一级内置 | `ProtoLens version` | `version` | 显示程序版本 |
| 一级业务 | `ProtoLens file input.bin` | `file` | `input.bin` 是位置参数 |
| 二级业务 | `ProtoLens file convert input.bin` | `file convert` | `input.bin` 是位置参数 |
| 三级业务 | `ProtoLens file convert batch ./inputs` | `file convert batch` | `./inputs` 是位置参数 |

更深层级沿用相同规则。每个路径可以独立声明参数、帮助和执行逻辑。父子关系由路径表达，各级业务命令都可直接继承 `TypedCommand<TOptions>`。

路径按完整单词区分大小写。命令词和长选项名以小写字母开头，可包含小写字母、数字和单个内部连字符。路径一旦开始，遇到选项或分隔符就停止向下匹配。若要把与子命令同名的词传给父命令，可写 `ProtoLens file convert -- batch`。

## 启动参数的语法角色

程序名之后的每一项都是启动参数。解析器保留原始边界，匹配和绑定阶段再根据路径与字段声明确定各项的角色。以下示例假设 `-t`、`-y` 是开关，`-o` 接收输出路径。

```text
ProtoLens -v file convert -ty -o - -- -input.bin
```

| 输入片段 | 语法角色 | 处理方式 |
| --- | --- | --- |
| `-v` | 全局选项 | 增加诊断详细程度 |
| `file convert` | 命令路径 | 两个命令词共同选择一个二级命令 |
| `-ty` | 短选项组合 | 依次启用 `-t` 和 `-y` |
| `-o -` | 带值选项及其值 | 单独的 `-` 是普通词，此处由输出字段解释为标准输出 |
| `--` | 分隔符 | 第一次出现时终止选项和子命令识别，分隔符本身不占用位置参数 |
| `-input.bin` | 字面位置参数 | 保留开头的横线。分隔符后的 `--help` 或第二个 `--` 也按字面量传入 |

### 选项的三个独立属性

| 属性 | 分类 | 设计约定 |
| --- | --- | --- |
| 作用域 | 根级、全局、局部 | 根级选项只适用于程序本身。各级共享全局选项。局部选项只属于声明它的完整路径，子命令不会自动继承 |
| 写法 | 短名、长名 | `-x` 是区分大小写的单字母短名，`--name` 是完整长名。两种拼写可指向同一个选项，短名显式声明 |
| 取值方式 | 布尔开关、计数、单值、多值 | 声明决定是否取值、如何转换以及能否重复。横线数量不影响作用域、路径深度或优先级 |

全局选项可放在路径之前或完整路径之后。局部选项只能放在所属路径之后，可与位置参数交错。一次调用允许多个相容的选项。`-v` 与 `-V` 区分大小写，`-q` 与 `-v` 互斥。

- 短选项从左到右绑定。第一个需要值的选项取走组内剩余字符，没有剩余字符时再读取下一项。`-n20` 与 `-n 20` 等价。`-oh` 将 `h` 交给 `-o`，不会触发帮助。
- 长选项允许 `--name value` 和 `--name=value`。只按第一个等号分割。`--name=` 保留显式空值，由字段判断是否接受。
- `-t - y` 是三个独立的参数。中间的 `-` 单独占一项，解析器不会把这三个参数拼成 `-t -y`。

## 内置命令与选项入口

`help` 和 `version` 以普通命令词进入命令树。`-h`、`--help`、`-V`、`--version` 统一登记为全局选项，均不增加路径深度。帮助选项可以指定任意层级的目标，版本选项只允许查询程序本身。仅指定 `-v` 等调节运行方式的选项时，缺少执行目标，指令无效。

| 请求 | 等价写法 | 唯一执行的操作 |
| --- | --- | --- |
| 根帮助 | `ProtoLens`、`ProtoLens help`、`ProtoLens -h`、`ProtoLens --help` | `HelpCommand` 显示根帮助 |
| 指定路径的帮助 | `ProtoLens help file convert`、`ProtoLens file convert -h`、`ProtoLens file convert --help` | `HelpCommand` 显示同一份二级帮助，跳过业务执行 |
| 程序版本 | `ProtoLens version`、`ProtoLens -V`、`ProtoLens --version` | `VersionCommand` 显示版本 |
| 版本命令的帮助 | `ProtoLens help version`、`ProtoLens version --help` | `HelpCommand` 显示 `version` 的用法 |

`help <路径>` 要求目标路径完整匹配，未知目标不能退回父级帮助。通过选项请求帮助时，仍须校验已提供的字段，允许缺少必填项，并跳过跨字段校验和业务执行。每一级的 `HelpCommand` 直接输出本级 `constexpr std::string_view` 常量，底层字符串具有静态存储期。

在 `help version` 中，`version` 是帮助目标，整条指令只有一个请求。`--help --version` 和 `-hV` 同时请求两种输出，`--version file convert` 和 `file convert --version` 将根级版本请求与业务路径混用。**冲突指令一律静默返回 `2`，不按优先级挑选其中一个请求。**

## 责任链如何选择命令

1. **解析一次。** `ProcessArguments` 跳过程序名。`ArgumentParser::Parse` 保留普通词、短选项串、长选项及其内联值、分隔符和字面量，生成只读的 `ParsedInstruction`。语法错误在此结束。
2. **建立顺序。** `CommandChain` 在构造时检查登记身份。普通命令按优先级降序稳定排序，默认值为路径深度，同优先级按登记顺序。只在默认顺序无法表达业务要求时显式指定优先级。
3. **读取前缀。** `ArgumentBinder::ReadGlobals` 消费路径前的全局选项。责任链识别内置命令词和根级请求，先检查已知冲突。指向具体路径的帮助请求继续按路径匹配。
4. **匹配路径。** `CommandSpec::MatchPath` 逐词匹配，再将剩余词元交给可选判别条件。每个候选节点只移动自己的视图。匹配期间不打开文件、不写输出、不启动任务。
5. **完成处理。** 命中后绑定剩余参数，合并前后两处选项并校验作用域、重复和互斥关系。检查通过后，显示目标帮助、输出版本或执行一次业务操作。无人接手时静默丢弃。

`Command::TryHandle` 是公开的非虚方法。`Match` 返回 `std::nullopt` 表示未匹配，返回有效的空视图表示已匹配且没有剩余参数。`HandleMatched` 的返回类型 `TerminalResult` 只包含 `Discarded` 和 `Handled`，从类型上排除了接手后继续传递的可能。

| 结果 | 责任链行为 | 应用行为 |
| --- | --- | --- |
| `Pass` | 将原请求交给下一节点 | 继续等待最终结果 |
| `Discarded` | 立即停止 | 不写标准输出和标准错误，退出码为 `2` |
| `Handled` | 立即停止，包括执行失败的情况 | `Result<void>` 表示成功且两个流均正常时返回 `0`，执行或流失败时返回 `1`。应用统一报告一次执行错误 |

## 类关系与生命周期

```mermaid
classDiagram
    direction TB
    class Command {
        <<abstract>>
        +Spec()
        +TryHandle(request, context)
        #Match(request, context)
        #HandleMatched(suffix, context)
    }
    class TypedCommand {
        <<abstract>>
        #Execute(options, context)
    }
    class HelpCommand {
        +Show(context)
    }
    Command <|-- TypedCommand
    Command <|-- HelpCommand
    Command <|-- VersionCommand
    TypedCommand <|-- ConcreteCommand
    CommandChain "1" *-- "0..*" Command
    CommandChain *-- HelpCommand
    CommandChain ..> VersionCommand
    TypedCommand *-- ParameterSchema
    TypedCommand *-- HelpCommand
    TypedCommand ..> ArgumentBinder
    CommandChain ..> ArgumentBinder
    Command ..> CommandContext
    Application ..> CommandChain
    Application ..> ArgumentParser
    Application ..> CommandContext
```

图中 `ConcreteCommand` 代表任意具体业务命令。`TypedCommand` 和 `ParameterSchema` 共用同一个参数类型 `TOptions`。空心三角指向基类，实心菱形表示所有权，虚线表示创建或借用。

| 对象 | 职责与有效期 |
| --- | --- |
| `Application` | 由 `main` 创建，借用结果流和诊断流。唯一入口 `Run(args)` 为本次调用创建指令、命令链和上下文 |
| `ArgumentParser`、`ParsedInstruction` | 解析器只借用参数。指令拥有词元数组，字符仍归调用方所有，须保持有效至分派结束 |
| `CommandChain` | 用 `std::unique_ptr<Command>` 独占登记节点。排序只移动所有权，构造失败或链销毁时释放全部已接管节点 |
| `Command`、`CommandSpec` | 抽象基类持有只读描述，封装路径、说明、优先级和判别条件。虚析构保证通过基类指针释放具体节点 |
| `TypedCommand<TOptions>` | 将 `Match` 与 `HandleMatched` 的实现标记为 `final`，持有参数规则和本级帮助。具体类实现 `Execute` |
| `ParameterSchema<TOptions>` | 随命令构造一次，持有默认值、成员指针和转换规则。每次绑定都从默认值副本开始 |
| `ArgumentBinder` | 前缀和后缀分别使用独立的绑定器。游标、位置索引和重复标记只在本次绑定中有效 |
| `CommandContext` | 按值保存全局选项，借用流与应用按需创建的分析引擎。`WithOptions` 复制选项并共享资源。顺序调用时，若工作线程数相同，可复用线程池 |
| `HelpCommand`、`VersionCommand` | 根帮助随链存活，本级帮助随命令存活。版本节点在分派时创建。命令词与选项入口共用对应的处理逻辑，输出流仅在请求期间借用 |

应用、命令链和节点禁用复制。复用同一条链时，每次分派都使用独立的请求状态。业务操作不得保留指向本次词元、参数对象或上下文的引用。依赖借用资源的任务必须在这些资源失效前结束。

## 字段声明与校验

`TOptions::Describe` 在构造规则时通过 `Declaration` 声明字段。用成员指针定位本次参数对象中的字段，避免规则捕获临时变量。`Input` 声明必填位置参数，`Flag`、`Integer`、`Text`、`List` 和 `Choice` 分别处理开关、整数、文本、列表与枚举映射。`Output` 和 `Yes` 封装常用选项约定。

- **登记时**检查全局保留名、长短名冲突、位置标签、整数默认值和枚举映射。判别标识与谓词必须成对提供。同一路径下的判别标识必须唯一。无效声明抛出 `std::invalid_argument`。
- **绑定时**检查取值数量、重复次数、转换和范围。开关重复出现保持开启，计数选项累加，列表按顺序追加，单值选项的长短名共用一次赋值机会。失败时丢弃本次副本。
- **执行前**由可选的 `TOptions::IsValid()` 检查跨字段关系。`Execute` 接收只读参数和上下文，通过 `Output()` 写结果，通过 `Log()` 写可选诊断，返回 `Result<void>`。静默选项只抑制可选诊断。

## 新增业务命令

1. 定义可独立复制的参数类型，在字段上给出默认值，通过 `Describe` 声明绑定规则。
2. 实现继承 `TypedCommand<TOptions>` 的具体类，在构造时提供 `CommandSpec` 和本级帮助常量，在 `Execute` 中完成业务操作。
3. 在应用层按完整路径登记节点，更新直接父级的帮助页。命令自行维护文案，修改选项时同步核对帮助中的拼写、默认值和示例。
4. 通过正常应用入口验证退出码与两个输出流。组件测试覆盖同优先级顺序、未命中放行、接手后停止、等价入口、互斥请求、分隔符，以及失败后再次调用时的默认值隔离。

[报文分析模块](../Message/README.zh-CN.md)介绍了实际登记的 `message boundary`、`message type` 和 `message relation` 命令、共用参数与报告范围。
