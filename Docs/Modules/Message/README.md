<!-- Copyright (c) 2026 Nelaric Contributors -->

English | [简体中文](README.zh-CN.md)

# Message analysis

Each command reads a raw binary stream and can run on its own. The [interleaved example in the project README](../../../README.md#为什么相邻报文不一定配对) illustrates two possible ordering assumptions on 26 bytes.

| Command | Work performed | Main JSON results |
| --- | --- | --- |
| `message boundary <input>` | Infer complete record ranges and nested structures | Framing rules in `hypotheses` |
| `message periodic <input>` | Detect raw markers, ordinal cycles and timed events | `raw_bytes` and schedule evidence in `hypotheses` |
| `message checksum <input>` | Recompute checks and test possible locations | Constraints, coverage and alternatives in `hypotheses` |
| `message type <input>` | Replay candidate cuts, discover types and verify predictions | Type partitions in `hypotheses` |
| `message relation <input>` | Reuse type analysis and compare order, fields and instances | `type_hypotheses` and `relationships` |

Run the following commands in the `ProtoLens/` project directory. Global options can precede the command path or follow the complete path.

```sh
mcpp run -q -- help message
mcpp run -q -- message periodic stream.bin --context capture.jsonl
mcpp run -q -- message checksum stream.bin --validate second.bin --format=json
mcpp run -q -- -j4 message type stream.bin --format=json
mcpp run -q -- message relation stream.bin -o relations.json
```

`--max-period` controls the maximum fixed stride and raw marker period in bytes. It accepts 2 through 65536 and defaults to 4096. `--format` accepts `auto`, `text` and `json`. Type and relationship analysis also accept `agent`. Relationship event views support `jsonl`. Automatic output uses text on stdout and JSON in a new file. `-o -` selects stdout. Existing files remain intact. No index or intermediate report is written by default. Reports can include original bytes.

## Additional captures and metadata

`message periodic`, `message checksum`, `message type` and `message relation` accept two optional inputs. The boundary command continues to read a single stream.

```sh
mcpp run -q -- message type primary.bin --validate second.bin --validate third.bin --context capture.jsonl -o types.json
mcpp run -q -- message relation primary.bin --context capture.jsonl --format=json
```

- Repeat `--validate` to check additional files. Only the primary file contributes to discovery. Each extra file starts a fresh replay of frozen framing, selectors, dictionaries and predictions. `FRAMING_MISMATCH` discards partial results when the framing fails. Relationship reports also test the frozen associations on each new capture. Read the separate framing, type and association results in each rule’s `external_validation`.
- `--context` reads UTF-8 JSON Lines up to 16 MiB. Each line describes one nonempty half-open byte range `[begin, end)`. Optional `file` defaults to 0 for the primary input, followed by 1, 2 and so on in validation argument order. An unambiguous basename is also accepted. Include at least one label or timestamp. Labels are nonempty strings up to 256 UTF-8 bytes. `timestamp_ns` is an unsigned integer counting Unix nanoseconds.
- Ranges for each file must be disjoint and in bounds. Invalid lines, duplicate keys and unknown keys produce a line number. Reusing a physical file as an independent capture is an error. Only fully contained records inherit labels. Timestamps inform schedule detection, validation and temporal coverage and never reorder the stream.

For a primary capture of at least 4096 bytes and a second capture of at least 2048 bytes, the sidecar could contain the following records.

```jsonl
{"file":0,"begin":0,"end":2048,"session":"s1","source":"client","direction":"out","protocol":"A","region":"setup"}
{"file":0,"begin":2048,"end":4096,"session":"s2","source":"server","direction":"in","protocol":"A","region":"data"}
{"file":1,"begin":0,"end":2048,"session":"s3","source":"client","direction":"out","timestamp_ns":1700000000000000000}
```

Multiple label values produce separate scopes. A contiguous `region` or `protocol` can discover its own framing. The resulting coordinates are translated back to the original file. Noncontiguous subsets retain original ordinals and hold out about the final quarter by byte weight. Source and direction may change within a conversation. A change in session, protocol, region or parent, or a missing original position, starts a new sequence.

## Trace a conclusion

1. Find the `scope_id` on a type partition or relation. Look up the matching `id` in `scopes`, then the `boundary_hypothesis_id` in `boundary.hypotheses`. These retain the original framing ranks, so IDs may have gaps. Each report includes the framing parameters and, for nested scopes, the parent layout.
2. An empty `nested_path` denotes the root. Each nonempty path element selects a one-based child structure in the corresponding level of the boundary report. `parent_scope_id` names the immediate parent and `parent_rule_id` names the rule that supplied the interior. Interpret `rule_ids` within the current level.
3. A relationship's `type_hypothesis_id` refers to this report's `type_hypotheses`. The endpoints' `type_id` values are local to that partition. Containment uses `parent_type_hypothesis_id` for the parent. Untyped observations omit the corresponding references.
4. A `PAIR` points back to the supporting `FIELD_MATCH` through `key_relation_id`. Both use the same observations. Review `examples`, `counterexamples`, `ambiguities` and `suggestions` to check the evidence and find distinguishing samples.

All raw ranges use zero-based, half-open file coordinates. Logical fields may be relative to the record start, actual length field end, a known payload start or the exclusive record end. The last anchor takes negative offsets. Opaque escaped symbols contribute to length but cannot supply known field values. Example fields such as `field_range`, `source_field_range` and `target_field_range` include complete wire representations, including recognized stuffed pairs.

## Periodic identifier detection

Start with `conclusion`. A reproducible schedule can yield `PERIOD_IDENTIFIED`. An `IDENTIFIED` result also requires independent identifier evidence. Other conclusions include `CANDIDATES`, `NO_PERIODIC_EVIDENCE` and `INSUFFICIENT_DATA`. Individual rules may be `INCONSISTENT`. Local and nested findings remain scoped. Inspect `search.status` and `search.limits` separately.

| Axis | Period unit | Observations |
| --- | --- | --- |
| `BYTE_OFFSET` | Original bytes | Compare markers at absolute phases, even without framing. `scope_id = 0` refers to `raw_bytes`. A marker can be inside a record |
| `RECORD_ORDINAL` | Contiguous records | Predict the mode of each phase and test the spacing of individual values. Unknowns retain their positions. Explicit source or direction lanes use positions within that lane |
| `TIMESTAMP` | Nanoseconds | Use only `timestamp_ns`. Provide a timestamp per record. Missing times, clock reversals and session changes interrupt sequences. Without times the clock axis is `UNAVAILABLE` |

For 32 repetitions of `A B A C`, the complete 128-row sequence has 63/126 equal pairs at lag 2, 124/124 at lag 4 and 120/120 at lag 8. The field repeats every four rows. A appears every two rows. The report separates the overall prediction from `IDENTIFIER_OCCURRENCE`, measures each split independently and lists redundant multiples under `harmonics`.

- The other model kinds are `VALUE_CYCLE`, `REPEATING_BLOCK`, `HIERARCHICAL_CYCLE`, `MODULAR_COUNTER`, `COUNTER_PROJECTION`, `INTERLEAVED_SEQUENCE`, `BYTE_MARKER` and `TIME_SCHEDULE`. Expressions include integers, masks, byte sequences, strings, ULEB128, dynamic positions, conditions and joint selectors. The ordered discovery sample preserves high-cardinality scalars.
- `lag.agreement` divides equal pairs by eligible pairs. The chance rate in each segment is `Σ nᵥ(nᵥ−1) / (N(N−1))`, weighted by eligible pairs. Gain subtracts chance agreement. Normalization divides gain by one minus chance agreement. Undefined comparisons and zero denominators yield `null`. Read `purity`, `phases` and `explained_information` alongside `validation`.
- Counters, derived values, framing phase, lengths, senders and persistence can explain apparent cycles. Compare `periodicity_evidence`, `independent_id_evidence` and framing-capped `evidence`. A high nibble changing every 16 rows and repeating after 256 can have strong periodicity and weak independent identifier support.
- Clock candidates use event gaps and small integer multiples. Residuals measure distance to the nearest slot. Tolerance takes the larger of twice the observed timestamp quantum and three times median absolute error, capped at 10% of the interval. The first event of a new sequence establishes phase and counts as `warmup`. Each slot accepts one hit. `events` gives misses, extras, duplicates, precision, recall, F1, median, P95 and maximum jitter, and drift in ppm.
- Each scope probes at most 256 expressions, 16 candidate lags and 16 frequent IDs per series. The lag limit is the smaller of 1024 records and one quarter of the longest uninterrupted fit run. Limits include 16 lanes per dimension, 16 time proposals per ID, 64 full schedule trials and 16 additional raw marker trials.

## Checksum detection

Inspect `hypotheses[].rule` for the profile, storage, byte domain, input intervals, treatment and activation test. Each retained example or failure includes original offsets and available stored and computed values. Use one or two ordered, disjoint half-open intervals. Anchors include record boundaries, actual length field edges, payload boundaries, trailer start and check field edges. Storage may be big-endian, little-endian or ASCII hexadecimal for a 1, 2 or 4 byte result.

- `WIRE` uses original bytes. `LAYER_WIRE` uses the parent-decoded input before local unescaping. `LOGICAL` uses known decoded symbols. Unknown bytes affect only rules that read them. Long records are read in bounded chunks from the input snapshot.
- `EXCLUDE` skips the stored bytes. `ZERO_FILL` supplies the same number of zeros. `INCLUDE_RESIDUE` also verifies a defined residue. Conditions can check equality, inequality, set or clear bits, a length interval or field presence. An inactive branch increments `not_applicable`. A required, absent output increments `missing_checksum`.
- The 33 profiles include 8, 16 and 32 bit byte sums and negative sums, 8 and 16 bit inverted byte sums, big-endian 8, 16 and 32 bit XOR words, and 16 and 32 bit word sums in both input orders. Incomplete words are right-padded with zeros. Other algorithms include the [Internet checksum](https://datatracker.ietf.org/doc/html/rfc1071), Fletcher-16, Fletcher-32 and [Adler-32](https://www.rfc-editor.org/rfc/rfc1950). Fletcher starts at zero, processes bytes modulo 255 or big-endian words modulo 65535 and places the second sum in the high half.
- [CRC-8](https://reveng.sourceforge.io/crc-catalogue/1-15.htm) profiles include SMBUS, MAXIM-DOW and SAE-J1850. [CRC-16](https://reveng.sourceforge.io/crc-catalogue/16.htm) profiles include ARC, MODBUS, IBM-3740, XMODEM, KERMIT, IBM-SDLC and USB. [CRC-32](https://reveng.sourceforge.io/crc-catalogue/17plus.htm) profiles include ISO-HDLC, ISCSI, MPEG-2 and BZIP2. Storage order is independent of reflection. The check vector is ASCII `123456789`. Search is confined to these named conventions.
- `constraint_evidence` measures recomputability. `algorithm_evidence`, `coverage_evidence` and `storage_evidence` separate the remaining questions. The fit can be `EXACT_MATCH`, `PARTIAL_MATCH` or `INCONSISTENT`. `alternatives` explains equivalent and contradicted hypotheses. `covered_checksum_ids` refers to other complete outputs included in a calculation. `controls` retains simpler explanations based on adding a literal, negating and adding, or XOR with one input byte, wire length, logical length or record ordinal. `independent_gain` compares against these rivals and observed marginal agreement. An equally effective alternative can yield `SIMPLER_DERIVATION` and leave the location unconfirmed.
- With a zero XOR across the record, any octet might be predicted from the rest. This can yield `CONSTRAINT_IDENTIFIED` with `CHECKSUM_LOCATION_AMBIGUOUS`. Repeated storage at a fixed displacement can trigger `DUPLICATED_STORAGE`. Other conclusions are `IDENTIFIED`, `CANDIDATES`, `AMBIGUOUS`, `NO_CHECKSUM_EVIDENCE`, `INSUFFICIENT_DATA` and `NO_USABLE_BOUNDARY`.
- Search considers up to 64 positions per storage width and 32 templates per location, probing at most 32 distributed fit rows. The discovery work allowance is 2 GiB of cumulative input. Each scope verifies up to 64 full rules and groups up to four outputs. The exact input dictionary holds up to 8 MiB and 65536 distinct inputs per scope. Split populations retain up to 4096 keys. Check `diversity_limited` for lower bounds.

### Verifying both signals

Framed searches respect `validation_start`. The first roughly three quarters of the discovery sample nominate rules. The remaining quarter confirms them. `discovery` includes both, `confirmation` isolates the latter and `validation` is the untouched ordered hold-out. Raw markers split a byte sample of up to 1 MiB and approximately three quarters of the input in the same way. Each external capture starts a fresh replay. Contradictions can lower support without refitting or changing earlier exclusions.

Permutation tests use up to 512 eligible pairs and 999 synchronized trials. Periodic controls preserve short contiguous blocks. Checksum controls count each novel input once. Each scope and search family uses the maximum statistic from each trial. Check `permutation_mean`, `permutation_percentile`, `adjusted_gain`, `adjusted_p_value` and `statistical_significance`. Degenerate controls leave significance unavailable. Checksums also report a uniform reference, empirical marginal background, distinct inputs and predictions, novel inputs and conflicts.

Supported and strong schedules respectively require at least 4/8 discovery cycles, 3/6 validation cycles, 16/64 comparisons, 85%/95% accuracy or event F1, 0.8/0.95 phase coverage, 0.2/0.35 gain and adjusted p at most 0.05/0.01. The corresponding checksum thresholds include 16/64 novel inputs, 95%/100% agreement and the same significance limits. Additional checks cover confirmation, coverage, diversity, stability and external captures.

## Type inference

Start with `conclusion`, then compare the individual `scopes[].conclusion` and `search.status`. The command's `status` includes weak candidates. A global type conclusion concerns the full outer interpretation. Local subsets and inner messages have separate findings.

| Conclusion | Interpretation |
| --- | --- |
| `IDENTIFIED` | Independent evidence supports a partition. Equivalent selectors may still exist. |
| `CANDIDATES` | Preliminary evidence merits another capture. |
| `AMBIGUOUS` | Distinct partitions in a scope have equal support and gains within five percentage points. |
| `NO_TYPE_EVIDENCE` | Enough observations were available but no useful type evidence emerged. |
| `INSUFFICIENT_DATA` | No usable outer scope or fewer than 16 held-out rows. |

`COMPLETE` means the implemented search ran to completion. `SEARCH_INCOMPLETE` can accompany any conclusion. See `limits` for skipped work. In a relationship report `search.type` covers the type search.

### Two discovery paths

| Method | Frozen expression |
| --- | --- |
| `INTEGER_FIELD`, `VARINT_FIELD` | One-, two- or four-byte unsigned integers with applicable byte orders, or canonical 32-bit ULEB128 |
| `BIT_FIELD`, `FLAG_COMBINATION` | Contiguous or disjoint bits within an octet, retaining the original bit positions |
| `BYTE_SEQUENCE`, `STRING_TOKEN` | Exact two- to eight-byte sequences, or UTF-8 tokens of 2 to 32 bytes ending at whitespace, punctuation, framing or record end |
| `ENUM_RANGE` | Gaps between observed values determine `inclusive_upper_bounds` |
| `CONDITIONAL_FIELD`, `VARIABLE_OFFSET` | A guarded location, or a code following a counted prefix, delimited token or variable-width integer |
| `COMPOSITE_FIELD`, `HIERARCHICAL_TYPE` | Two disjoint fields or up to three levels, potentially with different subtype positions for each major code |
| `STRUCTURAL_TYPE`, `LENGTH_BASED_TYPE` | Presence, equality to a common value or logical size |
| `IMPLICIT_TYPE` | A family of similar layouts even without an explicit code |

The field path scans numeric streams before vocabulary pruning. `field_roles` records evidence for `COUNTER`, `SEQUENCE`, `TIMESTAMP`, `LENGTH`, `CHECKSUM`, `SESSION_ID`, `ENDPOINT_ID`, `HIGH_ENTROPY` and `DERIVED_FIELD`. `COUNTER_PROJECTION` indicates a partial counter. Tests include signed modular steps, repeats, wraps and short interleaved progressions. Counter bits can coexist with independent type bits. Strong timestamp evidence requires independent capture time. Both detectors share the ordered discovery sample. In type and relationship reports, `scopes[].signals` shows frozen decisions and later validation. For identical inputs and options, match its family, enclosing scope ID and `scope_trial` to the corresponding detector report. Global `id` reflects report order. Unambiguously located, confirmed checksum outputs are excluded from selectors, targets and correlation keys using each row's physical spans. Weak roles affect priority. A periodic schedule alone cannot veto a real type.

`dependencies` lists copies, addition, multiplication, XOR, AND with a mask, logical right shifts, equal adjacent deltas and lengths with constant adjustments. Addition, multiplication and XOR accept literals or a third field. `modulus` records observed overflow. Delta checks use adjacent observations in one sequence. Inspect `validation_eligible`, `validation_matched` and counterexamples. A contradicted discovery equation is retained for review without refitting on the hold-out.

For example, `+4 UINT16_BE = +28 UINT16_BE + 13470` implies a low-byte displacement of 158 modulo 256. Those high nibbles cannot corroborate one another even when nominal prediction accuracy is high. Lineage includes physical inputs, transitive dependencies, guards, offset prefixes and structural measurements. Two operands of a joint expression remain distinct unless separate evidence links them.

The structure path compares lengths, invariant bits, byte-class layouts, delimiter positions, regional entropy and inner partitions. It compares a single family to up to eight medoids, checks stability after shortening the training prefix and freezes the representatives and rejection radius. Ties and outliers remain unassigned. `cluster_agreement` compares discovery partitions after removing shared features. This diagnostic adds no independent target.

Discovery assigns local labels by first occurrence. Selectors merge only when class correspondences and assignment failures agree throughout the primary replay. Each rule's `class_values` lists codes in type ID order. `selector_ambiguous` signals unresolved encodings or locations. `rules[].cross_file` preserves external tests for each alternative. Look for `CROSS_FILE_DISAGREEMENT` when the alternatives diverge. `hierarchy` describes conditional branches. A Cartesian grid leaves `hierarchy_direction_ambiguous` set. Application-level names require protocol knowledge.

### Inspecting a candidate

- `assignments` distinguishes assigned, unseen, missing, unknown, ambiguous and otherwise unclassified records. An inactive branch is `NOT_APPLICABLE`. Conditional coverage and fold tests only count applicable records. Length totals cover all assigned instances. `comparison` contrasts the first 32 positions of up to 256 records per type, including modes, invariant masks, entropy and missing values. Nested count distributions include only successfully partitioned sampled parents.
- `order` and `types[].order` aggregate continuous segments. For N messages, K observed classes and R runs, returns equal `R-K`, recurrence is `(R-K)/(N-K)` and transition rate is `(R-1)/(N-1)`. Numerators and denominators are pooled across segments. Position correlation measures position variance explained by class within segments. Coverage counts occupied bins in up to eight intervals. Segments with complete, nondecreasing, varying timestamps use capture time (`timed_segments`). Others use record positions. Long timelines merge adjacent bins to limit storage. The report includes mean, median and maximum run lengths and a periodicity check at lags 2 to 16. At least 12 assignments, position correlation at least 0.75 and recurrence below 0.35 trigger `ORDER_CORRELATED`. This flag alone is a warning about phases.
- `transitions` includes self-transitions. Each probability divides the edge count by all known successors of the same origin. Unknown labels and boundaries interrupt counts. This descriptive statistic never upgrades type support. Relationship tests such as `NEXT` use their own controls.
- `ablation` removes each component on identical rows, targets and controls. `contribution` subtracts the reduced gain from the full gain. An adequately tested combination adding at most two percentage points receives `REDUNDANT_COMPONENT`, `NO_INCREMENTAL_GAIN` and `UNNECESSARY_COMPOSITE`. Limited data yields `ABLATION_INCONCLUSIVE`.
- `scopes[].candidate_decisions` groups up to eight examples per stage, disposition and reason. Dispositions include `ACCEPTED`, `DEPRIORITIZED`, `REJECTED`, `EQUIVALENT`, `INCONCLUSIVE` and `NOT_EVALUATED`. A rule can have several reasons, so their counts overlap. `dependency_ids` refer to equations in the same scope.

## Iterative type analysis for agents

Run the examples from `ProtoLens/`. The default `--format=agent` view is compact JSON with up to three distinct partitions, risks, measurements, work counters and proposed actions. Use `--format=json` for the full report. Choose at most one view with `--summary`, `--detail`, `--evidence` or `--counterexamples`. All four views also support text.

```sh
mcpp run -q -- message type stream.bin --format=agent --save-run first.plrun
mcpp run -q -- message type --from-run first.plrun --summary --format=agent
mcpp run -q -- message type --from-run first.plrun --detail T001 --format=agent
mcpp run -q -- message type --from-run first.plrun --evidence T001 --format=json
mcpp run -q -- message type --from-run first.plrun --counterexamples R001 --format=agent
```

Use IDs actually returned by the run. Omit the stream for offline queries. These leave the original files unopened and report `execution.operation` as `QUERY` and `source_verification` as `NOT_REQUESTED`. Only `--save-run` creates a snapshot. The report destination is still controlled by `-o`.

### Following a candidate back to the record

| Reference | What it identifies |
| --- | --- |
| `T001` | One partition. `primary_rule` names the representative and `rule_ids` lists the equivalent expressions |
| `R001` | A frozen or explicitly requested rule, with its own pre-merge observations, ablation and failures |
| `S001` | Original scope, framing, holdout cutoff, search windows, reuse and limits |
| `D001` | Field equation, operands, held-out hits and failures |
| `P001`, `K001` | Complete periodic model or checksum constraint from the underlying detector |
| `E001`, `X001` | A finding or retained counterexample. `record_ordinal` is one-based. File and field ranges are zero-based |
| `A001` | Proposed action, arguments and prerequisites |

`--detail` accepts any ID in the table. `--evidence` and `--counterexamples` accept T or R IDs. `C001` identifies a class only within one partition. `F001` is the primary capture, followed by verification files in order. Keep `run_id` with each local ID. Follow `parent_run_id`, `origin` and `rule_key` across runs. Ranks and IDs in a child can differ from those in its parent.

Full JSON contains the pre-merge decision for every formal rule in `rule_ledger`. Read `supporting_evidence`, `contradicting_evidence` and `evidence_gaps` separately. `evidence_chain` gives the source, effect, measurements and applicable thresholds. `excluded_targets` records overlapping selectors, shared origins and confirmed nuisance roles. Follow `dependency_path` to inspect the equations. Prefixed references such as `related_dependencies` are unique within the run. The numeric `scopes[].dependencies[].id` remains local to a scope.

Compact views collapse repeated causes. For a T reference, inspect the representative first and query alternatives by their R IDs. Check `omitted`, `truncated` and `*_omitted` counts. Each rule counts all failures and affected records while retaining up to eight examples. Early search eliminations are summarized by stage and cause. Submit an unretained expression through `--selector` to evaluate it directly.

### Specifying a hypothesis or region

```sh
mcpp run -q -- message type stream.bin --selector "28:u16be" --format=agent
mcpp run -q -- message type stream.bin --selector "10:u8,15:u8" --format=json
mcpp run -q -- message type stream.bin --selector "5:u8&0xF0" --scope S001 --from-run first.plrun --format=agent
mcpp run -q -- message type stream.bin --from-run first.plrun --region "28:end" --save-run inner.plrun --format=agent
mcpp run -q -- message type stream.bin --exclude-region "0:8" --exclude-region "12:16" --format=agent
```

- Use `u8`, `u16be`, `u16le`, `u32be`, `u32le` or `uleb128`. A single byte accepts a nonzero hexadecimal mask. Position forms include `28`, `start+28`, `field_end+0`, `payload+4` and `end-2`. Physical overlap is checked per record even for different anchors.
- A comma joins two ordered fields. The command tests `CONTROL_A` and `CONTROL_B` separately and reports the common-target comparison in `ablation.without`. A successful control cannot promote a rejected composite.
- `conditional_contribution` compares the full pair with its major field alone within each major code. A branch requires 16 eligible rows and two minor values with at least four rows each. A gain above 0.02 yields `CONTRIBUTION_OBSERVED`. This can motivate a hierarchy check without raising the overall evidence grade.
- `--selector` bypasses global nomination. Checksum protection, role analysis, dependence checks, ablation and statistical controls still apply. `REJECTED`, `INCONCLUSIVE` and `NOT_EVALUATED` retain their reasons. Targeted checks report `search_status` as `NOT_REQUESTED` and `global_conclusion` as `null`.
- `--region` and repeatable `--exclude-region` use logical `[begin,end)` offsets in the current message layer. The word `end` denotes the end of each record. Every selector and independent observation must fit the included ranges. Framing, original coordinates, parent, session, sequence and holdout membership stay intact. Field roles, checksum coverage and dependencies can still use whole records to detect circular evidence. Whole-message length and nested composition do not earn local independent gain.
- Automatic search is bounded. A region adds up to 48 candidate starts and decoder lookahead at their original offsets. Accessible tail and interior anchors can still be used. Consult `analysis_scopes[].searched_record_starts` and `FIELD_POSITION_BUDGET`. Excluded, missing and unavailable bytes have distinct meanings.

### Replay, independent validation and relationships

```sh
mcpp run -q -- message type stream.bin --from-run first.plrun --verify R001 --format=agent
mcpp run -q -- message type stream.bin --from-run first.plrun --verify T001 --validate independent.bin --save-run second.plrun --format=agent
mcpp run -q -- message type stream.bin --from-run first.plrun --apply-action A001 --format=agent
mcpp run -q -- message relation stream.bin --from-run first.plrun --type-hypothesis T001 --format=json
```

Bind `--verify` to a specific `--from-run`. T replays the entire group and R replays one frozen expression. Early rejections without a model return `FROZEN_MODEL_UNAVAILABLE`. Start a separate analysis to change the region. In `message relation`, T selects the saved representative and R selects an individual expression. Inspect `type_reference` for the originating run, scope and rule. Relationship results never count as independent validation of their own type input.

Same-input replay preserves the original permutation family and adjusted significance. New hypotheses selected after inspecting a parent run carry `adaptive_selection` and have capped support pending independent confirmation. Appending `--validate` to a published partition checks primary file identity while reusing completed classification and statistics. Inspect `execution.primary_records_replayed` to see actual replay work. New codes outside the frozen vocabulary produce `UNSEEN_VALUE`. External disagreement can separate previously equivalent rules. Follow `EQUIVALENCE_BROKEN` and the child run's `origin`.

`next_actions` only proposes work. Pass `READY` actions' `argv` elements separately to ProtoLens. `NEEDS_RUN` requires a saved snapshot and `NEEDS_INPUT` requires a primary or independent capture. Schedule and checksum rechecks evaluate the frozen detector and report `signal_verification`. Conditional tests keep original ordinals, reset phase at sequence boundaries and compare the same targets across all slots in `phase_control`.

If a search limit leaves candidates untested, `VERIFY_SELECTOR` or `ABLATE_COMPONENTS` can fit a retained scalar or pair directly. These exploratory operations keep original record numbers. Check `execution.global_candidates_generated` to confirm that no global nomination ran.

Treat snapshots as sensitive capture data. They include raw examples, labels, candidate mappings and model information. The binary format has a version, lengths, content fingerprints and resource limits. The current per-file limit is 256 MiB. Fingerprints detect changes and accidental corruption and do not authenticate the author. Only load trusted snapshots. A renamed file with identical content can be replayed. A changed primary yields `RUN_INPUT_MISMATCH`. Repeated content cannot serve as independent validation. Both snapshots and reports require new destination paths.

## Relationships

| Kind | Observation and control |
| --- | --- |
| `NEXT` | Immediate successor compared with successors of other known origin types |
| `FOLLOW` | At least one target in a forward window compared with the same horizon at other origins |
| `CO_OCCURRENCE` | Target on either side, excluding the center record |
| `SEQUENCE` | Recurrent type pattern compared with a shorter history |
| `FIELD_MATCH` | Equal wire-order values, equal decoded integers, masked equality, a constant difference or unit increment, including wraparound for equal-width integers |
| `PAIR` | A field match unique in both directions without competing roles |
| `REPEAT` | Full wire identity, known logical identity or equal structure outside an inferred counter |
| `CONTAINS` | Presence and count of a child type within a parent, compared with other parent types when applicable |

Distance counts record positions. Adjacent records have distance one. Unknown types retain their positions. Candidate windows span 1, 2, 4, 8, 16 or 32 records. Ordered relationships stop at changes in session, protocol, region, parent, scope or discovery split. Held-out pairing needs complete windows on both sides. `incomplete` and `unknown` preserve unavailable opportunities. Controls keep target positions fixed in a block and rotate their values by about one quarter, one half and three quarters of the target population. The highest control hit count is retained.

`unique` and `ambiguous` separate unopposed and competing matches. `multiple_sources` counts origins competing for a target and `multiple_targets` counts origins with several targets. `MULTIPLE_KEYS` means that distinct rules produced the same unique pair edges throughout replay. File order alone cannot establish client or server roles, latency or causality.

Order relationships compare against frozen label phases, individual events and timestamp predictions in `schedule`. The `schedule_control` counts successes explained by the schedule on the same origins. `independent_gain` takes the lower of the original and remaining gain. A fully scheduled `NEXT` transition cannot establish a request and response pairing. If both candidate keys follow a confirmed cycle, the schedule also checks whether their two frozen phase values explain each match. Independent transaction keys can still support pairs. Confirmed checksum fields are also excluded in the untyped lane. `CHECKSUM_EQUALITY` only describes complete stored values after an independent unique match.

## Multi-round relationship analysis for agents

Run these commands under `ProtoLens/`. Choose the actual identifiers from the current output. A relationship run can discover types or import a frozen type rule and the matching scopes, dependencies, checksum protections and schedules.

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

### Results and references

`--format=agent` emits `protolens.message.relation.agent.v1` with up to three distinct groups and three different suggestions. `--format=json` emits the full `protolens.message.relation.v1` report. Omit the input for an offline query. `--save-run` creates a separate immutable snapshot. Use new paths for the snapshot and optional report output. Without these options the command writes only to standard output.

`relation_conclusion` is `IDENTIFIED`, `CANDIDATES`, `AMBIGUOUS`, `NO_RELATION_EVIDENCE` or `INSUFFICIENT_DATA`. Read `type_conclusion`, `search_status` and `type_search_status` separately. A targeted test has a null global conclusion and `NOT_REQUESTED` search status. Check the rule with `purpose=REQUESTED` even when its underlying comparison or one of its controls succeeds.

`summary.max_comparable_opportunities` is the largest per-rule minimum of held-out origins and control counts. Never pool these numbers across hypotheses. A scope with 61 held-out records can still yield `INSUFFICIENT_DATA` when every rule has at most 15 comparable opportunities. The summary folds duplicate views under `shared_observation_ids` only for the same segmentation, scope and split with identical complete assignment histories. The full report and individual queries retain their separate identities.

| Reference for `--detail` | Meaning |
| --- | --- |
| `L001` | Frozen association, canonical key, local and effective evidence and disposition |
| `G001` | Alternatives on related endpoints, including a representative and other members |
| `M001`, `X001` | Saved match or counterexample with original endpoint spans and competitors |
| `E001`, `A001` | Evidence measurement or registered operation |
| `U001` | Bounded transaction path, branch, merge or partial example |
| `F001`, `S001` | Input capture and original scope |
| `T001`, `R001`, `D001`, `P001`, `K001` | Type group, encoding, dependency, periodic model and checksum |

Interpret `C001` within its type vocabulary. Across runs, use `run_id`, `parent_run_id`, `type_reference`, `origin` and `relation_key`. A `PAIR` and its underlying `key_relation_id` share observations. Give them one vote. Consult `supporting_evidence`, `contradicting_evidence`, `evidence_gaps` and `alternative_explanations` separately. `evidence_chain` gives measurements, thresholds, sources and effects. Early exclusions are aggregated by reason in `rejected_candidates`.

### Specifying endpoints and conditions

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

- A field or pair test with no type and class arguments uses the untyped lane. Bind a saved partition to refer to classes. Select an original scope with `--scope S001`. Containment uses a parent and an immediate child. Other associations stay within one scope.
- Each key accepts the type selector grammar. Use one or two disjoint operands with equal arity on both sides. The default comparison follows the encodings and masks. The signed decimal `--delta` for `CONSTANT_DELTA` equals target minus source. `SEQUENCE_INCREMENT` allows equal-width wraparound in field tests.
- A requested tuple adds controls for each component. Automatic nomination tests a bounded set of ambiguous keys for increased uniqueness on discovery data. `ablation` reports the common origins, additional unique pairs, coverage loss, newly unmatched origins and newly uncovered targets.
- Use `--window` from 1 through 32, with 8 as the default for explicit windowed rules. `NEXT` always uses 1. `SEQUENCE` accepts 3 to 8 comma-separated classes and `CONTAINS` has no window. Use `--repeat EXACT`, `LOGICAL` or `STRUCTURAL`. Structural repetition requires a start-relative, unmasked one-byte `--exclude-counter`.
- Add exact labels with `--source-direction out` or `--target-direction in`. Both condition options accept expressions such as `5:u8&0x80=0x80`, `present(6:u8)`, `absent(6:u8)`, `class=C001,C002` or `phase=1/4`. Phases count from zero and require a confirmed ordinal cycle in the selected scope. Unreadable, missing and inapplicable inputs have distinct outcomes. Repeat and containment use their own eligibility rules.

### Traces, pages and graphs

```sh
mcpp run -q -- message relation stream.bin --from-run links.plrun --trace L001 --record F001:S001:105 --format=agent
mcpp run -q -- message relation stream.bin --from-run links.plrun --matches L001 --offset 0 --limit 128 --format=jsonl
mcpp run -q -- message relation independent.bin --from-run checked.plrun --matches L001 --file F002 --limit 20 --format=json
mcpp run -q -- message relation --from-run links.plrun --graph --format=json
mcpp run -q -- message relation --from-run links.plrun --graph --graph-kind INSTANCE_GRAPH --format=json
mcpp run -q -- message relation --from-run links.plrun --graph --graph-kind TRANSACTION_GRAPH --format=json
```

A record reference combines file, scope and one-based original ordinal. Offline instance views return retained samples. If `original_input_required` is set, supply the corresponding capture to materialize the page. The command checks its fingerprint and restores frozen selectors and metadata. `--offset` counts from zero. Use `--limit` up to 4096. JSON exposes totals, truncation and `next_offset`. JSON Lines emits one event per line. Materializing a page scans the capture for complete competitor windows without generating any new hypotheses.

For a keyed rule, `eligible = unique + ambiguous + unmatched`. Matched origins count unique and ambiguous hits together. One origin can contribute multiple `matching_edges`. The unique rate uses all eligible origins. `uniqueness_given_match` uses matched origins only. Targets have separate `eligible_targets` and `orphan_targets`. Check incomplete windows and unknown contenders before interpreting a miss. `timing` summarizes nonnegative capture timestamp differences for unique pairs in nanoseconds, with a sample of up to 1024 for quantiles. Capture labels can establish observed direction. Protocol roles still require independent evidence.

`TYPE_GRAPH` shows classes and rules. Observed transitions within original segments determine segment starts and ends, predecessor and successor counts, cycles and mutually reachable classes. A component uses its lowest class number. `isolated_in_view` describes only the displayed edges. `INSTANCE_GRAPH` shows retained edges. `TRANSACTION_GRAPH` shows bounded paths within one continuous sequence. The reconstruction separates one-to-one matches, multi-stage paths, fan-in, fan-out, repeated content and incomplete transactions. Competing edges stay ambiguous. The primary index retains at most 2048 origins per rule including up to 1024 discovery origins. Aggregate measurements continue beyond this limit. Transaction reconstruction uses up to 16384 edges, 512 example paths and 8 stages per path. Check `trace_limited`, `transaction_limit` and `truncated`. Derived graphs never increase upstream evidence.

### Controls and independent confirmation

- Rebuild both sides of the candidate graph for each displacement. Field matches and unique pairs take their own strongest displaced background. `counter_control` evaluates exact progressions at both endpoints. Fully scheduled hits provide no residual gain. Compare nearest targets, FIFO, LIFO, fixed distance, type, session, direction and counter explanations. `NO_ORDER_CONTRAST` flags insufficient variation in completion order.
- `checks` covers ordered holdout, five-fold rate stability on discovery, blocks, sessions, sources and external files. Previously viewed groups provide stability diagnostics. `statistical_validation` uses up to 512 held-out positions and 999 reproducible trials. Randomizations preserve local sequence blocks and available sender, direction and phase strata. Shuffle whole key tuples and recompute uniqueness. Order tests shuffle available labels, repeat tests exchange horizons, and containment compares same-length parent observations. Correction uses the largest centered statistic per trial within the reported family. Insufficient or degenerate samples yield `NOT_ESTABLISHED`.
- `--verify L001` reproduces the rule with its original statistical correction. New parameters on inspected data set `adaptive_selection` and limit evidence pending independent confirmation. Appending `--validate` checks the primary fingerprint, reuses primary measurements and replays each new file separately. Inspect `framing`, `type` and `relation` in `external_validation`. A stable type vocabulary can coexist with an `UNSTABLE` relationship.
- `next_actions` can compare keys and windows, check schedules or checksums, inspect conflicts and request independent captures. `READY` provides separate `argv` elements. `NEEDS_RUN` requires a saved run and `NEEDS_INPUT` identifies missing inputs. Suggestions never run automatically. Treat snapshots as sensitive, trusted data containing capture examples, labels and keys.

## Validation and evidence

Discovery includes the prefix already used by the framing rule. Records starting before `validation_start` contribute only to discovery. Children inherit the parent's split. Type and relation rules freeze before validation. Evidence from layers sharing a hold-out is dependent.

Each class predicts the mode of each independently measured structural feature. `validation.structural_validation` covers length, stable fields, variable distributions, optional fields, layout, payload, nesting and value constraints. Measurements include masks, character classes, delimiter bitmaps, window entropy and printable fraction, child count, the first four child lengths and thresholds from discovery. These are bounded indications of structure.

Each selector retains at most eight targets disjoint from itself and one another in both wire coordinates and known lineage. Ordinary controls use modes at the same length, falling back to pooled modes. Length groups exclude size, tail-relative fields and presence determined by length. A competing segmentation can suggest an ordinal or byte-phase control. Inner records can use position within the parent. Control selection uses only discovery observations.

- `raw_gain` compares with the pooled mode. `independent_gain` subtracts the control hit rate from the prediction rate across disjoint targets. `independent_prediction.eligible` counts record-target pairs. `independent_rows` counts each eligible message once. An informative target needs 16 observations, at least one control error and a gain of ten percentage points or more.
- Separation is `1 - prediction errors / control errors`. Negative separation indicates a worse prediction. No target or a perfect baseline gives `null`. The first target has separate `gain`, `witness` and `permutation_rate` fields. The last quantity is the expected match rate under random assignment preserving both marginals.
- `checks` covers the forward hold-out, up to five blocked discovery folds, withheld sessions and sources, leave-one-type-out and independent files. Blocked and grouped checks refit target modes within discovery, keeping the proposed selector. The withheld-type check tests dictionary rejection or absorption by another cluster after removing its medoid. This check cannot raise support. Unavailable metadata or insufficient groups yield `UNAVAILABLE`.
- The reproducible permutation sample retains up to 512 validation rows in blocks of 32. Synchronized label shuffles respect blocks, sequence boundaries, sources and eligibility patterns. `permutation_trials` is the actual count, normally 999. `permutation_mean` measures average null gain. `permutation_percentile` counts the fraction strictly below the observation. `adjusted_gain` subtracts the mean from the observed gain on this sample. `p_value` uses `(1 + trials at least as high) / (1 + trials)`. `adjusted_p_value` uses each shuffle's maximum gain across participating frozen rules in the same scope. Repeated exploration across scopes and files still warrants fresh evidence.
- With only ten held-out rows, or when all permutations tie the observed statistic, significance is `NOT_ESTABLISHED` and p values are `null`. Ten hits out of ten cannot establish a type when the random expectation is also 100%.

| Necessary type condition | SUPPORTED | STRONG |
| --- | ---: | ---: |
| Independent records and control opportunities each | 16 | 64 |
| Assignment coverage | 80% | 95% |
| Held-out records in each of at least two types | 4 | 12 |
| Informative independent targets | 1 | 2 |
| Independent gain | 20 percentage points | 35 percentage points |
| Maximum adjusted p value | 0.05 | 0.01 |

An `UNSTABLE` session, source or file check on at least 16 applicable records limits the conclusion to `CANDIDATES` while preserving primary-file evidence. A file incompatible with the frozen framing gets a separate `FRAMING_MISMATCH` result. Comparable rows must cover 60% of applicable messages. Types with at least four validation records must account for at least half the vocabulary and 80% of assignments. Gain above the permutation mean must reach 15 percentage points. Strong evidence also needs stable blocks and successful available session, source and file checks. Framing and encoding may cap `evidence` below `partition_evidence`. These heuristic grades do not estimate a probability of protocol correctness.

Relationships compute `local_evidence` separately. Supported and strong associations require 16 and 64 prediction and control opportunities, 80% and 95% accuracy, and gains of 20 and 35 percentage points respectively. Field matches also need 8 or 32 distinct keys. `PAIR` scores uniqueness on both the observed and control graphs. Effective supported and strong grades also require positive centered gains and adjusted p-values up to 0.05 and 0.01 respectively. A strong grade requires 95% availability among eligible and unknown origins, consistent holdout blocks and external confirmation. `rates.coverage` also includes clipped windows in the denominator. Upstream framing and class evidence cap the final grade. A zero or unavailable background gives a `null` lift.

## Search and resources

[MessageAnalysis](../../../ProtoLens/src/analysis/message/MessageAnalysis.cpp) runs framing on the controlling thread and submits scope tasks to the same engine. A child can borrow a frozen model only after its parent finishes. The controlling thread merges results in deterministic order. The final size and modification-time check cannot detect a replacement preserving both metadata values.

- Select up to three root groups, including the leading interpretation and representative full-coverage variable and fixed layouts when eligible. Distinct stuffing maps use separate logical views. Existing parent sample, payload and depth limits apply to nested analysis.
- Divide a 16 MiB discovery record allowance between root groups. Retain up to 4096 records per scope and use up to 256 for nomination. Search the first 32 starting offsets, 16 positions after dynamic anchors and eight trailing positions. Each partition has up to 64 classes and each scope verifies up to 32 selectors.
- Up to 12 additional metadata scopes can be selected. Field dependency checks compare up to 192 columns per scope, limit three-field confirmations and display at most 384 equations. Every primary row is still replayed. Type validation files use a bounded sample and a complete framing pass. Relationship windows continue through the full replay within each applicable scope.
- Relation nomination uses up to 512 discovery records, three partitions and 64 keys per scope. Sequences contain up to eight types. Records longer than 1024 bytes can be reread on demand to confirm complete wire equality.
- Each class or relationship retains up to three examples. Each hypothesis or relationship retains up to eight counterexamples. Up to eight orphan targets are retained separately. External files have their own sample limits. The example's `validation` flag distinguishes the two phases. One slot is reserved for a held-out observation if available. Text tables use `-` when validation or controls are unavailable. Inspect `search.truncated`, `search.limits`, the relation report's `search.type` and each scope's `truncated`. An unexamined alternative remains possible.

Exit codes follow the [CLI contract](../CLI/README.md). Insufficient data, no candidates and bounded searches produce reports and return 0. Execution, input or output failures return 1. An invalid instruction silently returns 2.
