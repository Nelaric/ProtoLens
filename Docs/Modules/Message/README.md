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

## Additional captures and metadata

`message type` and `message relation` accept two optional inputs. The boundary command continues to read a single stream.

```sh
mcpp run -q -- message type primary.bin --validate second.bin --validate third.bin --context capture.jsonl -o types.json
mcpp run -q -- message relation primary.bin --context capture.jsonl --format=json
```

- Repeat `--validate` to check additional files. Only the primary file contributes to discovery. Each extra file starts a fresh replay of frozen framing, selectors, dictionaries and predictions. `FRAMING_MISMATCH` discards partial results when the framing fails. In a relationship report these checks validate the referenced types. Relationship matching itself uses the primary stream.
- `--context` reads UTF-8 JSON Lines up to 16 MiB. Each line describes one nonempty half-open byte range `[begin, end)`. Optional `file` defaults to 0 for the primary input, followed by 1, 2 and so on in validation argument order. An unambiguous basename is also accepted. Include at least one label or timestamp. Labels are nonempty strings up to 256 UTF-8 bytes. `timestamp_ns` is an unsigned integer counting Unix nanoseconds.
- Ranges for each file must be disjoint and in bounds. Invalid lines, duplicate keys and unknown keys produce a line number. Reusing a physical file as an independent capture is an error. Only fully contained records inherit labels. Timestamps inform checks and temporal coverage and never reorder the stream.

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

The field path scans numeric streams before vocabulary pruning. `field_roles` records evidence for `COUNTER`, `SEQUENCE`, `TIMESTAMP`, `LENGTH`, `CHECKSUM`, `SESSION_ID`, `ENDPOINT_ID`, `HIGH_ENTROPY` and `DERIVED_FIELD`. `COUNTER_PROJECTION` indicates a partial counter. Tests include signed modular steps, repeats, wraps and short interleaved progressions. Counter bits can coexist with independent type bits. Strong timestamp evidence requires independent capture time. Check-byte candidates use a finite set of sum, negative sum, XOR, CRC16-CCITT-FALSE and CRC32-IEEE tests on complete, readable small records. Weak roles only reduce priority.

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

Relationships compute `local_evidence` separately. Supported and strong associations require 16 and 64 prediction and control opportunities, 80% and 95% accuracy, and gains of 20 and 35 percentage points respectively. Field matches also need 8 or 32 distinct keys. Upstream framing and class evidence cap the final grade. A zero or unavailable background gives a `null` lift.

## Search and resources

[MessageAnalysis](../../../ProtoLens/src/analysis/message/MessageAnalysis.cpp) runs framing on the controlling thread and submits scope tasks to the same engine. A child can borrow a frozen model only after its parent finishes. The controlling thread merges results in deterministic order. The final size and modification-time check cannot detect a replacement preserving both metadata values.

- Select up to three root groups, including the leading interpretation and representative full-coverage variable and fixed layouts when eligible. Distinct stuffing maps use separate logical views. Existing parent sample, payload and depth limits apply to nested analysis.
- Divide a 16 MiB discovery record allowance between root groups. Retain up to 4096 records per scope and use up to 256 for nomination. Search the first 32 starting offsets, 16 positions after dynamic anchors and eight trailing positions. Each partition has up to 64 classes and each scope verifies up to 32 selectors.
- Up to 12 additional metadata scopes can be selected. Field dependency checks compare up to 192 columns per scope, limit three-field confirmations and display at most 384 equations. Every primary row is still replayed. Validation files use a bounded sample and a complete framing pass.
- Relation nomination uses up to 512 discovery records, three partitions and 64 keys per scope. Sequences contain up to eight types. Records longer than 1024 bytes can be reread on demand to confirm complete wire equality.
- Each class or relationship retains up to three examples. Each hypothesis or relationship retains up to eight counterexamples. The example's `validation` flag distinguishes the two phases. One slot is reserved for a held-out observation if available. Text tables use `-` when validation or controls are unavailable. Inspect `search.truncated`, `search.limits`, the relation report's `search.type` and each scope's `truncated`. An unexamined alternative remains possible.

Exit codes follow the [CLI contract](../CLI/README.md). Insufficient data, no candidates and bounded searches produce reports and return 0. Execution, input or output failures return 1. An invalid instruction silently returns 2.
