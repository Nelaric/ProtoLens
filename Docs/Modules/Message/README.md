<!-- Copyright (c) 2026 Nelaric Contributors -->

English | [简体中文](README.zh-CN.md)

# Message analysis

Each command reads a raw binary stream and can run on its own. The [interleaved example in the project README](../../../README.md#为什么相邻报文不一定配对) illustrates two possible ordering assumptions on 26 bytes.

| Command | Work performed | Main JSON results |
| --- | --- | --- |
| `message boundary <input>` | Infer complete record ranges and nested structures | Framing rules in `hypotheses` |
| `message type <input>` | Replay candidate cuts, discover types and verify predictions | Type partitions in `hypotheses` |
| `message relation <input>` | Reuse type analysis and compare order, fields and instances | `type_hypotheses` and `relationships` |

Run the following commands in the `ProtoLens/` project directory. Global options can precede the command path or follow the complete path.

```sh
mcpp run -q -- help message
mcpp run -q -- -j4 message type stream.bin --format=json
mcpp run -q -- message relation stream.bin -o relations.json
```

`--max-period` controls only the maximum fixed stride in bytes. It accepts 2 through 65536 and defaults to 4096. `--format` accepts `auto`, `text` and `json`. Automatic output uses text on stdout and JSON in a new file. `-o -` selects stdout. Existing files remain intact. No index or intermediate report is written by default. Reports can include original bytes.

## Trace a conclusion

1. Find the `scope_id` on a type partition or relation. Look up the matching `id` in `scopes`, then the `boundary_hypothesis_id` in `boundary.hypotheses`. These retain the original framing ranks, so IDs may have gaps. Each report includes the framing parameters and, for nested scopes, the parent layout.
2. An empty `nested_path` denotes the root. Each nonempty path element selects a one-based child structure in the corresponding level of the boundary report. `parent_scope_id` names the immediate parent and `parent_rule_id` names the rule that supplied the interior. Interpret `rule_ids` within the current level.
3. A relationship's `type_hypothesis_id` refers to this report's `type_hypotheses`. The endpoints' `type_id` values are local to that partition. Containment uses `parent_type_hypothesis_id` for the parent. Untyped observations omit the corresponding references.
4. A `PAIR` points back to the supporting `FIELD_MATCH` through `key_relation_id`. Both use the same observations. Review `examples`, `counterexamples`, `ambiguities` and `suggestions` to check the evidence and find distinguishing samples.

All raw ranges use zero-based, half-open file coordinates. Logical fields may be relative to the record start, actual length field end, a known payload start or the exclusive record end. The last anchor takes negative offsets. Opaque escaped symbols contribute to length but cannot supply known field values. Example fields such as `field_range`, `source_field_range` and `target_field_range` include complete wire representations, including recognized stuffed pairs.

## Type selectors

The search tests unsigned one-, two- and four-byte fields in applicable byte orders, canonical ULEB128, contiguous single-byte masks, pairs of disjoint fields, logical sizes and structural signatures. Structural rules test presence and equality to common values. Composite values expose `major` and `minor` separately.

Discovery assigns local labels in order of first observation. Selectors share a partition only when their class correspondence and reasons for failed assignments agree throughout replay. Each rule's `class_values` lists codes in type ID order. Equal partitions can leave the actual encoding and mask unresolved.

`assignments` distinguishes assigned, unseen, missing, unknown, ambiguous and otherwise unclassified records. Validation never extends the vocabulary. Length totals cover all assigned instances. Profiles sample the first 32 logical bytes of up to 256 records per class to describe stable bits and varying columns. Nested `counts` describe sampled parents that were successfully partitioned. Rejected or unsampled parents do not count as empty parents.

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

Distance counts record positions. Adjacent records have distance one. Unknown types retain their positions. Candidate windows span 1, 2, 4, 8, 16 or 32 records. Ordered relationships stop at parent, scope and discovery boundaries. Held-out pairing needs complete windows on both sides. `incomplete` and `unknown` preserve unavailable opportunities. Controls keep target positions fixed in a block and rotate their values by about one quarter, one half and three quarters of the target population. The highest control hit count is retained.

`unique` and `ambiguous` separate unopposed and competing matches. `multiple_sources` counts origins competing for a target and `multiple_targets` counts origins with several targets. `MULTIPLE_KEYS` means that distinct rules produced the same unique pair edges throughout replay. File order alone cannot establish client or server roles, latency or causality.

## Validation and evidence

Discovery includes the prefix already used by the framing rule. Records starting before `validation_start` contribute only to discovery. Children inherit the parent's split. Type and relation rules freeze before validation. Evidence from layers sharing a hold-out is dependent.

A type predictor must use bytes disjoint from the selector in wire coordinates. Its control uses modes at the same logical length, falling back to the global mode when necessary. Length groups exclude presence and other direct consequences of size. The report includes neighboring-position controls and `permutation_rate`, the expected success rate under random assignment preserving both marginals.

`gain` is the observed hit rate minus the background rate. `lift` is `null` when the background is zero or unavailable. Check the denominators first. Zero validation trials cannot confirm a rule.

| Minimum condition | SUPPORTED | STRONG |
| --- | ---: | ---: |
| Validation and control trials each | 16 | 64 |
| Hit rate | 80% | 95% |
| Absolute gain over background | 20 percentage points | 35 percentage points |
| Type assignment coverage | 80% | 95% |
| Held-out records in each of at least two types | 4 | 12 |
| Distinct keys for field relationships | 8 | 32 |

Additional checks cover validation coverage, counters, cycles and stability. Type `partition_evidence` and relation `local_evidence` describe the current layer. Effective `evidence` is capped by the interpretations and classes used upstream. Small samples can still show `WEAK` hypotheses. These grades express support for review and do not estimate a probability of protocol correctness.

## Search and resources

[MessageAnalysis](../../../ProtoLens/src/analysis/message/MessageAnalysis.cpp) runs framing on the controlling thread and submits scope tasks to the same engine. A child can borrow a frozen model only after its parent finishes. The controlling thread merges results in deterministic order. The final size and modification-time check cannot detect a replacement preserving both metadata values.

- Select up to three root groups, including the leading interpretation and representative full-coverage variable and fixed layouts when eligible. Distinct stuffing maps use separate logical views. Existing parent sample, payload and depth limits apply to nested analysis.
- Divide a 16 MiB discovery record allowance between root groups. Retain up to 4096 records per scope and use up to 256 for nomination. Search the first 32 starting offsets, 16 positions after dynamic anchors and eight trailing positions. Each partition has up to 64 classes and each scope verifies up to 32 selectors.
- Relation nomination uses up to 512 discovery records, three partitions and 64 keys per scope. Sequences contain up to eight types. Records longer than 1024 bytes can be reread on demand to confirm complete wire equality.
- Each class or relationship retains up to three examples. Each hypothesis or relationship retains up to eight counterexamples. The example's `validation` flag distinguishes the two phases. One slot is reserved for a held-out observation if available. Text tables use `-` when validation or controls are unavailable. Inspect `search.truncated`, `search.limits`, the relation report's `search.type` and each scope's `truncated`. An unexamined alternative remains possible.

Exit codes follow the [CLI contract](../CLI/README.md). Insufficient data, no candidates and bounded searches produce reports and return 0. Execution, input or output failures return 1. An invalid instruction silently returns 2.
