<!-- Copyright (c) 2026 Nelaric Contributors -->

[English](README.md) | 简体中文

# 报文分析

五个命令读取同一种原始二进制文件。每条命令都能单独运行。先看 [README 的交错报文示例](../../../README.md#为什么相邻报文不一定配对)，可以在 26 个字节上比较两种配对顺序。

| 命令 | 执行范围 | JSON 中的主要结果 |
| --- | --- | --- |
| `message boundary <input>` | 推断完整报文范围和嵌套结构 | `hypotheses` 中的边界规则 |
| `message periodic <input>` | 检测原始标记、记录周期和定时事件 | `raw_bytes` 与 `hypotheses` 中的周期和独立证据 |
| `message checksum <input>` | 复算命名算法并核对存储位置 | `hypotheses` 中的校验约束、覆盖和替代解释 |
| `message type <input>` | 重放候选切分，发现类型并验证 | `hypotheses` 中的类型划分 |
| `message relation <input>` | 复用类型分析，比较顺序、字段和实例 | `type_hypotheses` 和 `relationships` |

在工程目录 `ProtoLens/` 执行以下命令。全局选项放在命令路径之前或完整路径之后。

```sh
mcpp run -q -- help message
mcpp run -q -- message periodic stream.bin --context capture.jsonl
mcpp run -q -- message checksum stream.bin --validate second.bin --format=json
mcpp run -q -- -j4 message type stream.bin --format=json
mcpp run -q -- message relation stream.bin -o relations.json
```

`--max-period` 控制定长边界和原始字节标记的最大周期，单位为字节，范围为 2 到 65536，默认 4096。`--format` 接受 `auto`、`text` 和 `json`，类型分析和关联分析还支持 `agent`，关联实例视图另支持 `jsonl`。默认向标准输出写文本，向新文件写 JSON。`-o -` 选择标准输出。现有输出文件不会被覆盖。默认不写索引或中间报告。输出可能包含原始字节。

## 验证文件与采集上下文

`message periodic`、`message checksum`、`message type` 和 `message relation` 另支持两个可选参数。单文件分析无需额外配置。`message boundary` 继续只读一个输入。

```sh
mcpp run -q -- message type primary.bin --validate second.bin --validate third.bin --context capture.jsonl -o types.json
mcpp run -q -- message relation primary.bin --context capture.jsonl --format=json
```

- `--validate` 可以重复。只有主文件参与边界、信号和类型发现。每份验证文件从头独立重放冻结的分帧规则、词典和预测目标。验证期间不会补充新类型，也不会把不同文件首尾相接。`FRAMING_MISMATCH` 表示无法完整按该边界重放，已读前缀不会计为成功。关联报告同时逐文件验证冻结的关联规则。每项关系的 `external_validation` 区分分帧、类型与关联结果。
- `--context` 指定一个 UTF-8 JSON Lines 文件，最多 16 MiB，每行一个对象。`file` 可省略，默认 0 代表主文件，1、2 等按 `--validate` 顺序编号。也可用没有歧义的文件基本名。`begin`、`end` 必填，表示原始字节区间 `[begin, end)`。至少提供一个标签或时间戳。标签为非空字符串，每项最多 256 个 UTF-8 字节。`timestamp_ns` 是无符号整数形式的 Unix 纳秒时间。
- 同一文件的区间不得重叠。未知键、重复键、越界、格式错误都会报告行号。同一物理文件不能重复作为验证输入。只有完全位于某个区间内的记录继承该区间的标签。未提供会话、来源或时间时保留未知状态。时间戳用于周期分析、验证和时间覆盖率，不改变文件顺序。

例如，主文件至少有 4096 字节、第二份文件至少有 2048 字节时，可以使用下列侧录数据。

```jsonl
{"file":0,"begin":0,"end":2048,"session":"s1","source":"client","direction":"out","protocol":"A","region":"setup"}
{"file":0,"begin":2048,"end":4096,"session":"s2","source":"server","direction":"in","protocol":"A","region":"data"}
{"file":1,"begin":0,"end":2048,"session":"s3","source":"client","direction":"out","timestamp_ns":1700000000000000000}
```

存在多组标签时会生成独立范围。连续的 `region` 或 `protocol` 可以单独推断分帧，再映射回主文件的绝对偏移。非连续子集保留原始序号，按所含字节数划出最后约四分之一做验证。方向或发送者变动可以发生在同一会话内，仍能观察往返交互。会话、协议、区域、父记录发生变化或序号中断时，连续统计重新开始。

## 如何跟踪一条结论

1. 找到类型或关系的 `scope_id`。在 `scopes` 中查找相同的 `id`，再按 `boundary_hypothesis_id` 找到 `boundary.hypotheses` 内的切分。保留原始排名编号，编号可能不连续。每条报告都包含所用边界规则的参数，嵌套范围同时包含父载荷布局。
2. `nested_path` 为空表示顶层。非空时，每个数字表示在该层边界报告中从 1 开始的子结构序号。`parent_scope_id` 指向直接父范围，`parent_rule_id` 指向确定载荷布局的父规则。当前层的 `rule_ids` 按当前层解释。
3. 关联中的 `type_hypothesis_id` 指向本报告的 `type_hypotheses`。`source.type_id` 和 `target.type_id` 仅在对应的类型划分内有效。包含关系的父类型使用 `parent_type_hypothesis_id`。无类型依赖的观察省略这些引用。
4. `PAIR.key_relation_id` 指向支持配对的 `FIELD_MATCH`，两项共享同一批观测。比较 `examples`、`counterexamples`、`ambiguities` 和 `suggestions` 可追踪证据与分歧。

所有原始范围都使用从 0 开始、右端点不包含在内的文件偏移。逻辑位置可以相对于报文起点、实际长度字段末尾、已知载荷起点和报文终点。最后一种使用负偏移。未知转义符号可以参与长度计数，但不能作为已知字段值。示例中的 `field_range`、`source_field_range` 和 `target_field_range` 保留整段原始字节，包括已识别的转义对。

## 周期性标识符检测

先看 `conclusion`。只有周期可复现时可以得到 `PERIOD_IDENTIFIED`。要得到 `IDENTIFIED` 还需要独立标识符证据。其他结果包括 `CANDIDATES`、`NO_PERIODIC_EVIDENCE` 和 `INSUFFICIENT_DATA`。单条规则还可以返回 `INCONSISTENT`。局部或内层范围的发现只影响该范围。搜索完整性见 `search.status` 和 `search.limits`。

| `axis` | `period` 的单位 | 观测方式 |
| --- | --- | --- |
| `BYTE_OFFSET` | 原始字节 | 在文件起点的绝对坐标上比较相位和标记。即使分帧失败也可运行。使用 `scope_id = 0` 和 `raw_bytes`，标记位置仍可能在一条记录内部 |
| `RECORD_ORDINAL` | 连续报文 | 冻结每个相位的众数，另测某个 ID 的出现间隔。断点重启，未知值保留原位置。显式的发送者或方向通道使用通道内序号 |
| `TIMESTAMP` | 纳秒 | 只使用 `timestamp_ns`。单条报文应有对应的采集时间。缺失、时钟回拨和会话变化会断开序列，时间缺失时报告 `UNAVAILABLE` |

例如 `A B A C` 重复 32 次，共 128 条记录。完整序列在滞后 2 时有 63/126 个相等对，在滞后 4 时有 124/124 个，在滞后 8 时有 120/120 个。字段整体的基周期为 4，A 每隔 2 条出现一次。报告将整体预测和 `IDENTIFIER_OCCURRENCE` 分开，发现集和留出集分别统计，倍周期列在 `harmonics`。

- `VALUE_CYCLE`、`REPEATING_BLOCK`、`HIERARCHICAL_CYCLE`、`MODULAR_COUNTER`、`COUNTER_PROJECTION`、`INTERLEAVED_SEQUENCE`、`BYTE_MARKER` 和 `TIME_SCHEDULE` 描述可重放的模型。字段表达式包括整数、位掩码、字节序列、字符串、ULEB128、可变位置、条件和联合编码。周期分析直接读取有序发现样本，保留高基数标量。
- `lag.agreement` 是相等对占有效对的比例。每段的随机相等率为 `Σ nᵥ(nᵥ−1) / (N(N−1))`，按有效对数加权。增益为观测值减去背景值，归一化时再除以 `1−背景值`。没有有效对或分母为零时相应统计为 `null`。`purity`、`phases` 和 `explained_information` 描述发现期相位模型，`validation` 检查实际预测。
- 计数器、派生字段、分帧相位、长度、来源及相邻重复都是竞争解释。分别查看 `periodicity_evidence`、`independent_id_evidence` 和受分帧限制的 `evidence`。例如高半字节每 16 条改变、每 256 条重复，可以有很强的周期证据，独立标识符证据仍为 `WEAK`。
- 时钟从事件差值和小整数倍估计间隔，按最近时隙计算残差。容差取观测时间量化单位的两倍和绝对残差中位数的三倍中的较大值，上限为周期的 10%。新段首次事件用来定相，记作 `warmup`。每个时隙最多命中一次。`events` 单列漏报、额外事件、重复、精确率、召回率、F1、中位和 P95 抖动、最大抖动及漂移 ppm。
- 每范围最多探测 256 个表达式，每字段最多 16 个候选滞后和 16 个常见 ID。记录滞后上限取 1024 与最长连续拟合段长度四分之一的较小值。每种通道最多 16 个，每个 ID 最多 16 个时间提案。完整验证最多 64 条记录或时间规则，另有最多 16 条原始标记规则。

## 校验和检测

在 `hypotheses[].rule` 中查看算法、参数、存储、字节域、覆盖区间、处理方式和生效条件。每个 `examples` 或 `failures` 样本保留绝对原始位置及可用的存储值与计算值。覆盖区间为左闭右开，支持两个按顺序、不重叠的输入区间。锚点可以引用记录首尾、实际长度字段首尾、载荷首尾、尾标记起点和校验字段首尾。存储可用大端、小端或 ASCII 十六进制。字宽按算法取 1、2 或 4 字节。

- `WIRE` 使用原始文件字节。`LAYER_WIRE` 使用已解码父层、尚未处理当前层转义的字节。`LOGICAL` 使用当前层已经确定的逻辑符号。未知符号只影响实际读取它的规则。大报文根据输入快照按需分块读取。
- `EXCLUDE` 跳过存储字节，`ZERO_FILL` 按宽度补零，`INCLUDE_RESIDUE` 还检查命名配置规定的残值。条件可按相等、不等、掩码置位或清零、长度范围及字段存在性生效。条件不满足计入 `not_applicable`，需要校验但存储缺失计入 `missing_checksum`。
- 目录固定为 33 种配置。字节累加及负和为 8、16、32 位，按位反和为 8、16 位。XOR 使用 8、16、32 位大端输入字，字累加使用 16、32 位大端或小端输入字，最后一个不完整输入字在右侧补零。另有 [Internet 校验和](https://datatracker.ietf.org/doc/html/rfc1071)、Fletcher-16、Fletcher-32 和 [Adler-32](https://www.rfc-editor.org/rfc/rfc1950)。Fletcher 从零开始，分别对字节和大端双字节按 255 和 65535 取模，第二累加值放在高半部。
- [CRC-8](https://reveng.sourceforge.io/crc-catalogue/1-15.htm) 包括 SMBUS、MAXIM-DOW、SAE-J1850。[CRC-16](https://reveng.sourceforge.io/crc-catalogue/16.htm) 包括 ARC、MODBUS、IBM-3740、XMODEM、KERMIT、IBM-SDLC、USB。[CRC-32](https://reveng.sourceforge.io/crc-catalogue/17plus.htm) 包括 ISO-HDLC、ISCSI、MPEG-2、BZIP2。输入反射与存储端序独立。校验向量是 ASCII `123456789`。搜索范围限于命名配置。
- `constraint_evidence` 衡量复算，`algorithm_evidence`、`coverage_evidence`、`storage_evidence` 分别衡量算法、覆盖和位置。`EXACT_MATCH`、`PARTIAL_MATCH`、`INCONSISTENT` 描述匹配情况。`alternatives` 说明等价或被反例区分的解释。`covered_checksum_ids` 指向本报告内被完整覆盖的其他校验输出。`controls` 保留由单个输入字节、原始长度、逻辑长度或记录序号进行加法、取负后加法或异或的简单解释，`independent_gain` 对照它们及实际边际背景。若替代解释同样有效，则标记 `SIMPLER_DERIVATION`，保留位置不确定性。
- 整段 XOR 为零时，省略任意一个字节都可能复算它。此时可返回 `CONSTRAINT_IDENTIFIED`，保留 `CHECKSUM_LOCATION_AMBIGUOUS`。固定偏移上的副本会标为 `DUPLICATED_STORAGE`。其他结论包括 `IDENTIFIED`、`CANDIDATES`、`AMBIGUOUS`、`NO_CHECKSUM_EVIDENCE`、`INSUFFICIENT_DATA` 和 `NO_USABLE_BOUNDARY`。
- 每个存储宽度最多 64 个位置，每个位置最多 32 个覆盖模板，按最多 32 条分散的发现记录初筛。发现探测按 2 GiB 输入计算量设限，每范围最多完整验证 64 个规则，归并为最多 4 组输出。精确输入字典按范围限 8 MiB、65536 个不同输入，每个分组统计最多保留 4096 个键。实际计数受限时保留 `diversity_limited`。

### 两项检测如何验证

有边界的分析沿用 `validation_start`。发现样本的前约四分之三用于提名，最后约四分之一用于确认。两部分合计为 `discovery`，确认部分另列 `confirmation`，从未参与提名的顺序留出集另列 `validation`。原始标记在最多 1 MiB、至多约文件前四分之三的字节样本中作相同划分。独立文件分开重放。验证失败可以降低证据，不会回到前面重选字段。

置换检验最多使用 512 个有效对和 999 轮同步置换。周期控制保留短连续块，校验和控制只纳入相对发现集新增且首次出现的输入。每个范围、每类搜索按同轮最大统计量校正。查看 `permutation_mean`、`permutation_percentile`、`adjusted_gain`、`adjusted_p_value` 和 `statistical_significance`。对照退化时无法建立显著性。校验和另列均匀参考值、实际边际背景、不同输入、不同预测、新输入、冲突数。

周期证据的支持级和强级分别要求至少 4/8 个发现周期、3/6 个留出周期、16/64 个可比观测、85%/95% 命中率或事件 F1、0.8/0.95 相位覆盖、0.2/0.35 增益及校正 p 值不超过 0.05/0.01。校验约束的两个等级分别要求至少 16/64 个新增输入、95%/100% 匹配和相同的显著性门槛。还会检查发现期确认、覆盖、多样性、稳定性及独立文件结果。

## 类型判别

先看顶层 `conclusion`，再查 `scopes[].conclusion` 和 `search.status`。`status` 描述本次命令是否产生候选，弱假设也会保留在报告中。全局结论采用可用的顶层解释，局部范围、子消息和元数据子集有各自的结论。

| 结论 | 如何使用 |
| --- | --- |
| `IDENTIFIED` | 有通过独立验证的划分，逐条检查可能等价的选择器 |
| `CANDIDATES` | 有可复查的初步信号，需要独立样本确认 |
| `AMBIGUOUS` | 同范围有同等级且独立增益相差不超过 5 个百分点的不同划分 |
| `NO_TYPE_EVIDENCE` | 样本足够检查，未发现有效类型证据 |
| `INSUFFICIENT_DATA` | 无可用顶层范围或留出记录不足 16 条 |

搜索状态独立为 `COMPLETE` 或 `SEARCH_INCOMPLETE`。后者可与任何结论并存，`limits` 列出触发的限制。关联报告的 `search.type` 单独表示类型搜索。完整只指当前实现的候选集合。

### 两条发现路径

| 方法 | 可复查的规则 |
| --- | --- |
| `INTEGER_FIELD`、`VARINT_FIELD` | 1、2、4 字节无符号整数及适用的字节序，或规范的 32 位 ULEB128 |
| `BIT_FIELD`、`FLAG_COMBINATION` | 单字节连续位掩码或非连续位组合，值保留原始位位置 |
| `BYTE_SEQUENCE`、`STRING_TOKEN` | 2 至 8 字节的精确字节串，或以空白、标点、分帧边界或记录结尾终止的 2 至 32 字节 UTF-8 词元 |
| `ENUM_RANGE` | 从观测值间隔发现分界，`inclusive_upper_bounds` 保存冻结的闭上界 |
| `CONDITIONAL_FIELD`、`VARIABLE_OFFSET` | 由前置条件决定是否读取、读取哪一列，或跳过长度前缀、词元、可变宽整数后读取 |
| `COMPOSITE_FIELD`、`HIERARCHICAL_TYPE` | 组合两个不重叠的字段，或按主类选择不同子类位置，最多三级 |
| `STRUCTURAL_TYPE`、`LENGTH_BASED_TYPE` | 字段存在性或常见值测试，或按逻辑长度分组 |
| `IMPLICIT_TYPE` | 由结构特征形成的消息家族，可在没有独立类型码时提出 |

字段路径在限制词表前扫描原始数值流。`field_roles` 给出 `COUNTER`、`SEQUENCE`、`TIMESTAMP`、`LENGTH`、`CHECKSUM`、`SESSION_ID`、`ENDPOINT_ID`、`HIGH_ENTROPY`、`DERIVED_FIELD` 等解释。`COUNTER_PROJECTION` 表示截取了计数器的一部分。计数器检查相邻步长、重复、回绕和短交错序列。低位计数器与高位类型可以共存。时间戳的强确认依赖独立采集时间。校验与周期分析共用同一份有序发现样本。`scopes[].signals` 在类型和关联报告中给出冻结决定及验证结果。输入和选项相同时，可用分析方法、所属范围编号和 `scope_trial` 对照独立检测报告。全局 `id` 取决于报告排序。仅对位置无歧义且发现期独立确认的校验输出，按每条报文的实际原始范围排除选择器、验证目标和关联键。弱标记只影响优先级，周期性本身不会否决真实类型。

`dependencies` 在同一范围记录相等、加法、乘法、异或、按位与、逻辑右移、相邻差分相等和长度加常量。加法、乘法和异或可以使用常量或第三个字段。`modulus` 表示观测到的回绕。相邻差分只跨越真实相邻记录。复核时保留 `validation_eligible`、`validation_matched` 及反例区间。发现阶段的依赖关系在留出验证前冻结，验证失败的关系不会反过来释放候选重新训练。

例如 `+4 UINT16_BE = +28 UINT16_BE + 13470` 对应低字节加 158 后按 256 回绕。两端高半字节即使预测命中率很高，也不能互相作证。依赖图追踪物理范围、传递来源、条件字段、变偏移前缀和结构输入。共享输入或派生关系会阻断交叉验证。三字段关系的两个操作数不会仅因共同参与运算就被认定为相互派生。

结构路径从长度、重复位、字节类别排列、分隔符位置、区域熵和内层分割选择特征。最多尝试 8 个以实测记录为中心的簇，与单簇结果比较。缩短训练样本复核稳定性，冻结中心和拒绝半径。距离相同或超出半径的记录保留歧义或未见状态。`cluster_agreement` 在去掉与字段选择器共用的特征后比较发现集分组，只供解释，不能增加独立目标数。

规则按发现阶段首次出现次序建立局部编号。主文件全量重放的类别对应和失败原因都一致时，规则归入同一划分。`class_values` 按编号保存各选择器的值，`selector_ambiguous` 表示编码或位置仍待区分。`rules[].cross_file` 保存每条等价规则各自的外部验证，发生分歧时可查 `CROSS_FILE_DISAGREEMENT`。`hierarchy` 保存条件树。完整笛卡尔组合会标明 `hierarchy_direction_ambiguous`，工具不会猜测业务名称。

### 如何读一条候选

- `assignments` 区分已分配、未见值、缺失、未知字节、歧义和其他未分类。条件不成立单列为 `NOT_APPLICABLE`，条件规则的覆盖率和分块测试只统计适用记录。长度统计覆盖所有已分配实例。`comparison` 横向比较每类前 256 条记录中前 32 个位置的众数、固定位、熵和缺失数。已采样且分割成功的父消息才进入子消息数量分布。
- `order` 和 `types[].order` 汇总连续段。单段有 N 条消息、K 个不同类型、R 个连续游程时，再出现次数为 `R-K`，重复度为 `(R-K)/(N-K)`，切换率为 `(R-1)/(N-1)`。跨段累计分子和分母后再相除。位置相关度是由类型解释的段内位置平方和占比。覆盖率统计各类在最多 8 个区间中的出现比例。时间戳完整、非递减且有变化的段按采集时间计算（`timed_segments`），其余按记录位置计算。长跨度用合并后的时间格近似。另有平均、中位和最大游程长度、2 到 16 阶的周期性检查。至少 12 条已分类消息的位置相关度达到 0.75 且重复度低于 0.35 时标记 `ORDER_CORRELATED`。单独出现时只提示阶段性。
- `transitions` 保留自转换。概率为该起点到终点的次数除以该起点的全部有效后继次数。未知类型和范围边界会断开序列。它是描述性统计，不参与类型证据升级。关联命令的 `NEXT` 等规则另有预测对照。
- `ablation` 在相同验证行、控制和目标上分别去掉每个分量。`contribution` 为完整增益减去删除该分量后的增益。充分验证后，额外增益不超过 2 个百分点的组合会记录 `REDUNDANT_COMPONENT`、`NO_INCREMENTAL_GAIN` 和 `UNNECESSARY_COMPOSITE`。样本不足保留 `ABLATION_INCONCLUSIVE`。
- `scopes[].candidate_decisions` 按阶段、处置和原因记录次数及每项最多 8 条示例，包含 `ACCEPTED`、`DEPRIORITIZED`、`REJECTED`、`EQUIVALENT`、`INCONCLUSIVE`、`NOT_EVALUATED`。一条规则可以有多个原因，不能把所有原因的计数直接相加。`dependency_ids` 引用同一范围中的依赖公式。

## Agent 多轮类型分析

在工程目录运行以下示例。`--format=agent` 输出精简 JSON，默认列出至多三个不同的类型分组、主要风险、统计结果、工作量和后续操作。`--format=json` 保留完整报告。`--summary`、`--detail`、`--evidence`、`--counterexamples` 四个视图互斥，可以分别配合文本或机器输出使用。

```sh
mcpp run -q -- message type stream.bin --format=agent --save-run first.plrun
mcpp run -q -- message type --from-run first.plrun --summary --format=agent
mcpp run -q -- message type --from-run first.plrun --detail T001 --format=agent
mcpp run -q -- message type --from-run first.plrun --evidence T001 --format=json
mcpp run -q -- message type --from-run first.plrun --counterexamples R001 --format=agent
```

示例编号只说明用法，请以当前快照实际返回的 ID 为准。查询省略原始输入，不会重新打开报文或执行分析。`execution.operation` 为 `QUERY`，`source_verification` 为 `NOT_REQUESTED`。省略 `--save-run` 时不会创建快照。`-o` 仍然只控制报告目的地。

### 从候选追溯到记录

| 引用 | 查询含义 |
| --- | --- |
| `T001` | 一个类型划分。`primary_rule` 是代表规则，`rule_ids` 列出等价规则 |
| `R001` | 一条冻结或显式指定的规则。可分别查询合并前的证据、消融和反例 |
| `S001` | 原始 Scope、边界、验证起点、分析范围、复用状态和限制 |
| `D001` | 字段方程、适用位置、留出命中和反例 |
| `P001`、`K001` | 周期模型或校验约束的完整独立检测结果 |
| `E001`、`X001` | 单项证据或保留的反例。`record_ordinal` 从 1 开始，文件与字段范围从 0 开始 |
| `A001` | 一项后续操作及其参数和前置条件 |

`--detail` 接受表中任一引用。`--evidence` 和 `--counterexamples` 接受 T 或 R 编号。`C001` 仅表示特定分组中的一个类别。`F001` 代表主文件，随后依次是验证文件。快照内的 ID 固定，跨轮使用 `run_id`、`parent_run_id`、`origin` 和 `rule_key` 追踪来源。新快照中的首位可能对应不同对象。

完整 JSON 的 `rule_ledger` 在合并前为每条正式规则保留独立判断。`supporting_evidence`、`contradicting_evidence`、`evidence_gaps` 分别表示支持证据、风险或反对证据、尚未获得的证据。`evidence_chain` 提供测量、阈值、来源和影响。`excluded_targets` 说明选择器重叠、共享来源和非类型角色，`dependency_path` 可继续定位字段方程。`related_dependencies` 等带前缀的引用在整个快照中唯一，`scopes[].dependencies[].id` 仍是所在 Scope 的局部数字。

精简视图合并同一原因的重复展示。查询 T 编号时优先展示代表规则，使用 `rule_ids` 继续查询单条 R 规则。查看 `omitted`、`truncated` 和各项 `*_omitted` 判断展示范围。反例按规则记录事件总数及受影响报文数，每条规则最多保留八个代表性样例。早期自动筛选的决策按阶段和原因聚合，未保留的临时候选可用 `--selector` 重新验证。

### 指定字段和区域

```sh
mcpp run -q -- message type stream.bin --selector "28:u16be" --format=agent
mcpp run -q -- message type stream.bin --selector "10:u8,15:u8" --format=json
mcpp run -q -- message type stream.bin --selector "5:u8&0xF0" --scope S001 --from-run first.plrun --format=agent
mcpp run -q -- message type stream.bin --from-run first.plrun --region "28:end" --save-run inner.plrun --format=agent
mcpp run -q -- message type stream.bin --exclude-region "0:8" --exclude-region "12:16" --format=agent
```

- 支持 `u8`、`u16be`、`u16le`、`u32be`、`u32le` 和 `uleb128`。单字节可附非零十六进制掩码。位置可写成 `28`、`start+28`、`field_end+0`、`payload+4` 或 `end-2`。不同锚点仍按每条报文实际使用的字节检查重叠。
- 双字段组合使用一个逗号连接两个有序字段，自动产生 `CONTROL_A` 和 `CONTROL_B`。共同目标上的消融结果见 `ablation.without`。某个单字段对照成功不会使被淘汰的复合规则通过。
- `conditional_contribution` 在每个主类型下，分别比较完整组合与仅用主字段的预测。每个分支至少需要 16 条有效记录，且至少两个子类型各有 4 条记录。增益超过 0.02 时标记为 `CONTRIBUTION_OBSERVED`，可据此复核层级结构，整体证据等级不随之提升。
- `--selector` 直接验证指定假设，跳过全空间搜索。校验保护、角色、依赖、消融及统计验证仍生效。`REJECTED`、`INCONCLUSIVE` 和 `NOT_EVALUATED` 保留其原因。`search_status` 为 `NOT_REQUESTED`，`global_conclusion` 为 `null`。
- `--region` 和可重复的 `--exclude-region` 使用当前层的逻辑字节区间 `[begin,end)`，`end` 可表示报文终点。每个选择器和验证目标的所有读取均受限制。边界、原始坐标、父记录、会话、序号和留出划分保持不变。字段角色、校验覆盖与依赖仍可借助完整记录防止循环验证。整条报文的长度和嵌套结构不计作局部独立收益。
- 自动搜索采用有界窗口。指定范围在原始偏移上补充至多 48 个起始位置及解码前瞻，仍可使用可读的尾部和内部锚点。查看 `analysis_scopes[].searched_record_starts` 和 `FIELD_POSITION_BUDGET`。指定范围外的字节、缺失字节和不可读字节有不同的处理。

### 复验、追加样本和关联分析

```sh
mcpp run -q -- message type stream.bin --from-run first.plrun --verify R001 --format=agent
mcpp run -q -- message type stream.bin --from-run first.plrun --verify T001 --validate independent.bin --save-run second.plrun --format=agent
mcpp run -q -- message type stream.bin --from-run first.plrun --apply-action A001 --format=agent
mcpp run -q -- message relation stream.bin --from-run first.plrun --type-hypothesis T001 --format=json
```

`--verify` 必须绑定 `--from-run`。T 编号复验整个分组，R 编号只复验对应冻结规则。没有冻结模型的早期拒绝会返回 `FROZEN_MODEL_UNAVAILABLE`。变更区域时使用新一轮分析，不能同时要求原样复验。在 `message relation` 中，T 编号选择原分组的代表规则，R 编号直接选择具体规则。`type_reference` 标出原快照、Scope 和规则。关联结果不会反向计入类型证据。

相同输入复验保留最初置换检验的比较范围和校正显著性。基于同一数据提出的新选择器或区域标记为 `adaptive_selection`，独立确认前限制证据等级。为已发布的假设追加 `--validate` 时，主文件仍进行内容一致性检查，已完成的分类和统计可以直接复用。`execution.primary_records_replayed` 记录真实重放量。验证文件使用冻结词典，新值记录为 `UNSEEN_VALUE`。外部文件可将原本等价的规则分开，检查 `EQUIVALENCE_BROKEN` 以及子快照的 `origin`。

`next_actions` 仅给出建议。`READY` 操作提供独立的 `argv` 元素，直接作为 ProtoLens 的参数传递。`NEEDS_RUN` 需要保存快照，`NEEDS_INPUT` 需要提供主文件或独立样本。周期复核和校验区域复核使用冻结检测器，输出 `signal_verification`。条件分析保留原始报文序号，在序列边界重置相位，对全部相位比较同一组验证目标，详见 `phase_control`。

如果自动搜索因预算限制跳过了候选，`VERIFY_SELECTOR` 或 `ABLATE_COMPONENTS` 可以直接验证保留下来的单字段或组合。它们属于后续探索，沿用原来的记录编号。查看 `execution.global_candidates_generated` 可以确认没有启动新一轮全空间搜索。

快照含原始样例、采集标签、候选映射和模型信息，按报文数据的敏感级别保存。二进制格式包含版本、长度、内容指纹和资源限制，当前单文件上限为 256 MiB。指纹用于识别文件变化和意外损坏，不提供来源认证。只读取可信快照。文件改名但内容不变时仍可复验。修改主文件会触发 `RUN_INPUT_MISMATCH`，重复提交相同内容不能充当独立验证。快照和报告均要求使用新的输出路径。

## 关联判断

| 标识 | 观察及对照 |
| --- | --- |
| `NEXT` | 直接后继，与其他已知来源的后继比较 |
| `FOLLOW` | 前向窗口内至少有一个目标，与相同窗口的其他来源比较 |
| `CO_OCCURRENCE` | 两侧窗口中有目标，排除中心实例 |
| `SEQUENCE` | 重复类型片段，检查缩短历史后是否仍有相同预测力 |
| `FIELD_MATCH` | 比较原始顺序一致的字段、解码整数、掩码、固定差值或单位增量。同宽整数的单位增量可跨越回绕点 |
| `PAIR` | 上述匹配中双向唯一、无角色冲突的实例 |
| `REPEAT` | 比较完整原始内容、已知逻辑内容或排除候选计数器后的结构 |
| `CONTAINS` | 在同一父实例内统计子类型及数量，按适用的其他父类型作对照 |

距离按报文序号计算，相邻为 1。未知类型仍占一个位置。候选窗口从 1、2、4、8、16、32 条报文中选择。不同会话、协议、子区域、父实例、分析范围和发现与验证区间之间不建立顺序关系。验证配对时，左右两侧都需要完整窗口。`incomplete` 和 `unknown` 保留不可用机会。对照在同一数据段保留目标类型的位置，分别轮换约四分之一、二分之一和四分之三的目标值，使用三者中最高的命中数。

`unique` 与 `ambiguous` 反映唯一和竞争匹配。`multiple_sources` 表示多个来源能使用同一目标，`multiple_targets` 表示来源有多个目标。`MULTIPLE_KEYS` 表示不同规则在全量重放中产生了相同的唯一实例配对。文件方向只代表先后顺序，不能据此判定客户端、服务端、时延或因果关系。

顺序关联使用 `schedule` 中冻结的类型相位、单个事件和时钟规则作为竞争解释。`schedule_control` 统计同一批来源中能被这些规则解释的命中，`independent_gain` 取原增益与剩余增益中的较低值。可以完全按周期解释的 `NEXT` 关系不能单独证明请求响应。两个键都呈现已确认的周期时，另测两个冻结相位值能否解释每次匹配。独立事务键仍可参与匹配。无类型通道同样排除已确认校验字段。`CHECKSUM_EQUALITY` 仅在独立键产生唯一配对后描述完整可读存储值的相等次数。

## Agent 多轮关联分析

`message relation` 支持从原始文件直接发现关联，也能读取 `message type` 保存的分帧、字段依赖、词典和信号模型。下面的编号都是示例。按快照返回的 ID 选择实际对象。命令在 `ProtoLens/` 中执行。

```sh
mcpp run -q -- message relation stream.bin --format=agent --save-run links.plrun
mcpp run -q -- message relation --from-run links.plrun --summary --format=agent
mcpp run -q -- message relation --from-run links.plrun --detail L001 --format=json
mcpp run -q -- message relation --from-run links.plrun --evidence L001 --format=agent
mcpp run -q -- message relation --from-run links.plrun --matches L001 --format=json
mcpp run -q -- message relation --from-run links.plrun --counterexamples L001 --format=agent
mcpp run -q -- message relation --from-run links.plrun --conflicts L001 --format=agent
mcpp run -q -- message relation --from-run links.plrun --compare L001,L002 --format=json
mcpp run -q -- message relation stream.bin --from-run links.plrun --apply-action A001 --format=agent
mcpp run -q -- message relation stream.bin --from-run links.plrun --verify L001 --validate independent.bin --save-run checked.plrun --format=agent
```

### 结论、对象和查询

`--format=agent` 的默认摘要最多展示三个不同关系组的代表和三项不同的操作。精简 JSON 使用 `protolens.message.relation.agent.v1`，完整 JSON 使用 `protolens.message.relation.v1`。省略原始输入时只读已保存的快照。`-o` 控制报告输出，`--save-run` 单独保存不可变快照。两者都要求使用新路径。未指定输出路径时不写文件。

`relation_conclusion` 使用 `IDENTIFIED`、`CANDIDATES`、`AMBIGUOUS`、`NO_RELATION_EVIDENCE`、`INSUFFICIENT_DATA`。`type_conclusion` 单独表示上游类型证据。`search_status` 与 `type_search_status` 区分完整、受限和未请求搜索。指定关系时，全局关联结论为 `null`，关联搜索为 `NOT_REQUESTED`。请查看 `purpose=REQUESTED` 的实际规则。单字段对照或底层匹配成功不会替复合键或唯一配对通过验证。

`summary.max_comparable_opportunities` 在每条规则上分别取留出机会和对照次数中较小的值，再取这些值中的最大值。不能将不同规则的验证次数相加。即使某个范围中有 61 条留出记录，若所有候选最多只有 15 次可比较机会，仍会报告 `INSUFFICIENT_DATA`。在同一切分、相同分析范围和相同验证起点下，只有完整保留的实例判定全部一致时，摘要才通过 `shared_observation_ids` 折叠其他视图。完整报告和单条规则查询保留独立编号。

| `--detail` 引用 | 解释 |
| --- | --- |
| `L001` | 一条可复验的关联，含 `relation_key`、局部证据、最终证据及处置 |
| `G001` | 相同端点和预测任务上的竞争解释，包含代表和成员 |
| `M001`、`X001` | 一个已保留的匹配或反例，含端点、原始字段位置和竞争者 |
| `E001`、`A001` | 单项测量或已登记的后续操作 |
| `U001` | 一条有界事务路径、分支、汇合或未完成样例 |
| `F001`、`S001` | 输入文件和原始范围 |
| `T001`、`R001`、`D001`、`P001`、`K001` | 冻结类型分组、具体编码、字段方程、周期和校验模型 |

`C001` 必须结合所属类型分组解释。跨快照通过 `run_id`、`parent_run_id`、`type_reference`、`origin` 和 `relation_key` 跟踪。一个 `PAIR` 和它的 `key_relation_id` 共享观测，不能视为两次独立验证。`supporting_evidence`、`contradicting_evidence`、`evidence_gaps` 和 `alternative_explanations` 分别说明支持、风险、未知条件和其他解释。`evidence_chain` 提供测量、阈值、来源及影响。每个正式假设保留自己的处置，早期自动筛选按原因汇总在 `rejected_candidates` 中。

### 指定冻结类型、端点和条件

```sh
mcpp run -q -- message type stream.bin --save-run types.plrun --format=agent
mcpp run -q -- message relation stream.bin --from-run types.plrun --type-hypothesis T001 --kind NEXT --source-class C001 --target-class C002 --format=agent
mcpp run -q -- message relation stream.bin --from-run types.plrun --type-hypothesis T001 --kind FOLLOW --source-condition "class=C001,C002" --target-class C003 --window 6
mcpp run -q -- message relation stream.bin --from-run types.plrun --type-hypothesis T001 --kind SEQUENCE --sequence "C001,C002,C003"
mcpp run -q -- message relation stream.bin --kind FIELD_MATCH --source-key "4:u16be" --target-key "28:u16be" --comparison CONSTANT_DELTA --delta -13470 --window 8
mcpp run -q -- message relation stream.bin --from-run types.plrun --type-hypothesis T001 --kind PAIR --source-class C001 --target-class C002 --source-key "2:u8,4:u16be" --target-key "6:u8,28:u16be" --window 16 --save-run pair.plrun --format=json
mcpp run -q -- message relation stream.bin --kind REPEAT --repeat STRUCTURAL --exclude-counter "4:u8"
mcpp run -q -- message relation stream.bin --from-run types.plrun --kind CONTAINS --parent-type-hypothesis T001 --source-class C001 --type-hypothesis T003 --target-class C002
```

- 省略类型与类别的 `FIELD_MATCH` 或 `PAIR` 使用无类型通道。类型条件必须引用已有快照。可用 `--scope S001` 选择原始范围。包含关系使用相邻父子范围，其他关系不跨范围配对。
- `--source-key` 与 `--target-key` 复用类型分析的字段语法。两端各写一个或两个字段，分量数必须相同。默认按掩码和编码选择比较方式。`CONSTANT_DELTA` 定义为目标值减来源值，使用有符号十进制差值。`SEQUENCE_INCREMENT` 在同宽无符号整数上允许加一回绕，仅作字段关系使用。
- 显式双键执行两个单字段对照。自动搜索只尝试在发现样本上存在歧义且能够改善唯一配对的有限组合。`ablation` 同时给出共同来源、增量唯一率、覆盖损失、新增未匹配来源和失去覆盖的目标。
- `--window` 取 1 到 32，显式规则默认使用 8。`NEXT` 固定为 1，`SEQUENCE` 使用 3 到 8 个类型，`CONTAINS` 不接受距离。`REPEAT` 可选 `EXACT`、`LOGICAL`、`STRUCTURAL`，结构比较需用 `--exclude-counter` 明确一个相对记录起点的无掩码单字节。
- 两端支持 `--source-direction out`、`--target-direction in` 等精确采集标签。`--source-condition` 和 `--target-condition` 可以写 `5:u8&0x80=0x80`、`present(6:u8)`、`absent(6:u8)`、`class=C001,C002` 或 `phase=1/4`。相位从零开始，周期需在该范围有已确认的记录周期模型。缺失、不可读和条件不成立分别统计。重复和包含使用自身的适用性规则。

### 匹配、追踪与图

```sh
mcpp run -q -- message relation stream.bin --from-run links.plrun --trace L001 --record F001:S001:105 --format=agent
mcpp run -q -- message relation stream.bin --from-run links.plrun --matches L001 --offset 0 --limit 128 --format=jsonl
mcpp run -q -- message relation independent.bin --from-run checked.plrun --matches L001 --file F002 --limit 20 --format=json
mcpp run -q -- message relation --from-run links.plrun --graph --format=json
mcpp run -q -- message relation --from-run links.plrun --graph --graph-kind INSTANCE_GRAPH --format=json
mcpp run -q -- message relation --from-run links.plrun --graph --graph-kind TRANSACTION_GRAPH --format=json
```

记录坐标为文件、范围及从 1 开始的原始序号。实例视图不加原始文件时只返回快照保留的样例。出现 `original_input_required` 时可带上对应文件重放。重放会核对指定文件的指纹并复用冻结模型及采集标签。`--offset` 从 0 开始，`--limit` 每页最多 4096。使用 JSON 查看总数、`next_offset` 及截断状态，JSON Lines 每行一个事件。按页重放会扫描该文件以确认完整窗口，无需重新生成候选。

对于有键的关系，`eligible = unique + ambiguous + unmatched`。命中来源数等于唯一和歧义之和，一条命中来源可产生多条 `matching_edges`。唯一配对率以全部可判断来源为分母。`uniqueness_given_match` 仅在命中来源内计算。目标端独立统计 `eligible_targets` 及 `orphan_targets`。窗口不足、可能存在未知竞争者和条件不适用都需要结合原因解释。`timing` 只计算有时间戳、非负的唯一配对采集时间差，单位为纳秒，分位数使用最多 1024 个样本。方向由独立标签提供，文件顺序不赋予业务角色。

`TYPE_GRAPH` 展示类别和规则。`segment_starts`、`segment_ends`、前后继数量、循环和 `transition_component` 来自原始分段内的类型转换。互相可达的类别以分组中最小类别编号标识。`isolated_in_view` 仅表示该节点与本次展示的关系边没有连接。`INSTANCE_GRAPH` 展示保留的实例边，`TRANSACTION_GRAPH` 展示同一连续序列内的有界路径，每条边附带关系和事务编号。重建区分一对一、多阶段、一对多、多对一、汇合、分支、内容重复与未完成事务。竞争路径保持歧义。每条规则的主文件索引最多 2048 个来源，其中发现段最多 1024 个，聚合计数继续覆盖完整重放。事务图最多使用 16384 条边、512 条路径、每条 8 个阶段。检查 `trace_limited`、`transaction_limit` 和 `truncated`。图与事务不参与上游类型和关系的证据升级。

### 关联对照与跨文件确认

- 将目标值错位后重新建立完整的双向候选图。字段匹配和唯一配对分别取三个错位对照中最高的背景命中。记录位置可以预测两端字段时，另计 `counter_control`。仅按周期即可解释的命中不提供独立增益。顺序对照包括最近目标、FIFO、LIFO、固定距离、类型、会话、方向及计数器。缺少区分样本时会提示 `NO_ORDER_CONTRAST`。
- `checks` 区分顺序留出、发现段五折成功率稳定性、分块、会话、来源和逐文件验证。已查看的组仅作为稳定性诊断。`statistical_validation` 使用最多 512 个留出位置和 999 次可复现检验。在原序列内保持局部块、来源、方向及可用相位分层，字段置换移动整组键值，唯一配对每次重新计算。顺序检验置换可用标签，重复内容比较原窗口和后续窗口，父子关系使用同长度的父实例。校正使用同检验族每轮最大的中心化统计量。样本不足或退化时显著性为 `NOT_ESTABLISHED`。
- `--verify L001` 原样复验，保留最初的统计校正。已查看数据上的新参数会标明 `adaptive_selection`，独立确认前限制最终等级。追加 `--validate` 时核对主文件，复用主统计，外部文件各自重放。`external_validation` 的 `framing`、`type`、`relation` 分别报告结果。类型通过时关联仍可能为 `UNSTABLE`。未在该文件上执行的关系不能记作验证成功。
- 可通过 `next_actions` 复核竞争键、改变窗口、控制周期、核对校验、检查歧义或要求新的独立采集。`READY` 提供独立的 `argv` 参数，`NEEDS_RUN` 需要先保存分析，`NEEDS_INPUT` 指明缺少的输入。建议不会自行执行。只打开可信快照，避免泄露报文样例、关联键和采集标签。

## 验证和证据等级

发现阶段使用边界规则已经接触过的前缀。起点早于 `validation_start` 的报文只用于发现。子消息继承父消息的划分。类型及关联规则在验证前冻结。不同层次使用同一留出区间时，其证据彼此依赖。

类型验证使用每类冻结的众数预测独立结构特征。`validation.structural_validation` 分别列出长度、稳定字段、变化分布、可选字段、排列、载荷、嵌套和取值约束。观测包括字节掩码、字符类别、分隔符位图、短窗口的熵与可打印比例、子消息数、前四条子消息的长度排列及发现集阈值。特征是有界的结构线索，不能推导出完整协议语法。

同一行的特征必须与选择器和其他目标在原始坐标与依赖来源上独立。每个候选最多保留 8 个目标。普通字段与同长度记录的众数比较，样本不足时回退到整体众数。按长度分组会排除长度本身、尾部相对位置和长度直接决定的存在性。若另一套分帧提示周期性细分，会同时试验记录相位或起始字节相位。嵌套消息会试验父记录内的位置。控制模型只按发现集表现选取。

- `raw_gain` 是相对整体众数的提升。`independent_gain` 是全部独立目标的命中率减去对照命中率。`independent_prediction.eligible` 计算可比较的“记录、目标”对，同一条消息在 `independent_rows` 中只算一次。单个目标至少有 16 次可比较观测、对照有错误且增益至少 10 个百分点才计入 `independent_targets`。
- 分离度等于 `1 - 类型模型错误数 / 对照错误数`。负数表示预测更差。没有可比目标或对照没有错误时返回 `null`。`validation` 下的 `gain`、`witness` 和 `permutation_rate` 描述首个目标，最后一项是固定两侧边际频率的随机标签期望命中率。
- `checks` 列出主文件顺序留出、发现集内最多五折的分块复核、按会话或来源整组留出、留一类型和逐文件复核。分块及分组复核重新拟合目标众数，选择器仍取自发现集。显式类型留一测试检查从词典移除的值能否保持未知，聚类测试检查删除中心后样本会否被其他簇吸收。此项不参与证据升级。缺少元数据或没有可比较的组时为 `UNAVAILABLE`。
- 随机检验按 32 条记录的块做可复现抽样，最多取 512 条留出记录。固定来源、会话、序列范围和可比较性，在块内同步打乱所有冻结规则的标签。`permutation_trials` 为实际次数，通常为 999。`permutation_mean` 是随机增益均值，`permutation_percentile` 为严格低于观测增益的比例，`adjusted_gain` 等于同一抽样上的观测增益减去随机均值。`p_value` 用 `(1 + 不低于观测值的次数) / (1 + 置换次数)`。`adjusted_p_value` 改用同范围每次置换的最大增益，校正范围是该范围内实际参加检验的冻结规则。不同分帧和文件间的重复探索仍需独立样本复查。
- 若只有 10 条留出记录，或全部置换得分相同，显著性为 `NOT_ESTABLISHED`，p 值为 `null`。即使 10 次全部命中，随机期望同样为 100% 时也不会得到可靠类型结论。

| 类型判别必要条件 | SUPPORTED | STRONG |
| --- | ---: | ---: |
| 独立验证记录及对照次数分别至少 | 16 | 64 |
| 可分类比例至少 | 80% | 95% |
| 至少两类各自的留出记录数 | 4 | 12 |
| 有效独立目标数至少 | 1 | 2 |
| 独立增益至少 | 20 个百分点 | 35 个百分点 |
| 校正后 p 值至多 | 0.05 | 0.01 |

若至少 16 条适用记录的跨会话、跨来源或跨文件复核为 `UNSTABLE`，主文件证据仍然保留，结论降至 `CANDIDATES`。无法按冻结边界切分的文件单列 `FRAMING_MISMATCH`。两种等级另要求有效行覆盖适用记录的 60%，至少一半词表且至少 80% 的已分类记录来自留出支持数达到 4 的类别，扣除随机均值后的增益至少为 15 个百分点。强证据还需跨块稳定，并通过可用的会话、来源及外部文件复核。分帧或编码限制可使最终 `evidence` 低于本层 `partition_evidence`。这些是启发式门槛，不能解释为协议正确率。

关联仍独立计算 `local_evidence`。普通和强关联分别需要至少 16 和 64 次验证及对照，命中率至少 80% 和 95%，增益至少 20 和 35 个百分点。键匹配还分别需要至少 8 和 32 个不同键。`PAIR` 的命中数和背景均按双向唯一性计算。最终普通和强证据还需正的置换调整增益及至多 0.05 和 0.01 的校正 p 值。强证据要求可比较率达到 95%、分块稳定并获得外部确认。用于评分的可比较率按可判断来源数除以可判断与未知来源数之和计算。`rates.coverage` 另计不完整窗口。最终等级受边界、类型和参与类别的支持程度限制，零背景或无对照时 `lift` 为 `null`。

## 搜索和资源

[MessageAnalysis](../../../ProtoLens/src/analysis/message/MessageAnalysis.cpp) 在调用线程完成边界分析，随后将范围任务交给同一个分析引擎。父任务完成后，子任务才能借用冻结的父模型。结果在调用线程按稳定顺序合并。报告发布前再检查输入大小和修改时间，无法发现同时保持这两项不变的替换。

- 至多选择三组根切分，优先保留首选解释及具有全局覆盖的变长和定长解释。逻辑映射不同的转义规则分开处理。嵌套分析沿用现有父样本、载荷字节和深度限制。
- 类型发现的 16 MiB 记录预算在各根组间分配，每个范围最多保留 4096 条记录。候选初筛最多使用 256 条。检查前 32 个起始偏移、动态锚点后的 16 个偏移和结尾 8 个位置。每个划分最多 64 类，每个范围最多完整验证 32 条规则。
- 最多新增 12 个上下文范围。单个范围的字段依赖配对最多使用 192 列，三字段确认有独立工作量上限，最多展示 384 个等式。完整的主文件分类仍逐条重放。类型验证文件在同样的记录预算内取样，并检查整份文件的切分。关联匹配在各自适用的范围内持续重放，超过类型取样上限后仍统计关系。
- 每个范围的关联提名最多使用 512 条发现记录、三种类型划分和 64 个关联键。重复序列最长 8 条。长于 1024 字节的记录按需回读比较，完整内容相等才能确认原始重复。
- 每类或每项关系最多保留 3 个正例，每项假设或关系最多保留 8 个反例，目标端另存最多 8 个孤立样例。各外部文件单独计数。样本的 `validation` 标志区分发现和独立验证。有留出实例时为它保留一个位置。文本表格用 `-` 表示没有可用的验证或对照。查看 `search.truncated`、`search.limits`、关联报告的 `search.type` 和各范围的 `truncated` 可了解搜索限制。未搜索的解释仍可能成立。

退出码沿用 [CLI 约定](../CLI/README.zh-CN.md)。证据不足、未发现候选和受限搜索仍会生成报告并返回 0。执行、输入或输出失败返回 1。无效指令静默返回 2。
