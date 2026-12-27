// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Record type evidence independently of candidate presentation.
 */
export module protolens.analysis.message.type.evidence;

import std;
export import protolens.analysis.message.record;

/// Diagnostics owned by one logical scope or one frozen selector.
export namespace protolens::analysis::message::type
{
/// Distinguish uncertainty about a code from an incomplete enumeration.
enum class Conclusion
{
    Identified,      ///< Supported partition.
    Candidates,      ///< Needs confirmation.
    Ambiguous,       ///< Competing partitions.
    NoTypeEvidence,  ///< No useful separation.
    InsufficientData ///< Too few repeated rows.
};

/// Nonexclusive alternative explanations for a selector or target.
enum class Role
{
    Counter,            ///< Repeated fixed step.
    Sequence,           ///< Ordered with gaps.
    Timestamp,          ///< Time progression.
    Length,             ///< Record size or extent.
    Checksum,           ///< Known aggregate.
    SessionId,          ///< Session association.
    EndpointId,         ///< Source association.
    HighEntropy,        ///< Broad distribution.
    DerivedField,       ///< Dependent expression.
    CounterProjection,  ///< Part of a counter.
    OrderCorrelated,    ///< Long contiguous runs.
    ChecksumSuspected,  ///< Unconfirmed checksum.
    ChecksumConstraint, ///< Ambiguous location.
    ChecksumConfirmed,  ///< Frozen check field.
    PeriodicIdentifier, ///< Recurrent code.
    PeriodicProjection, ///< Repeating counter bits.
    SlotId,             ///< Repeating block.
    InterleavedId,      ///< Independent lane.
    FramingPhase        ///< Subdivided frame.
};

/// One role and the evidence for applying a penalty.
struct RoleEvidence
{
    Field field;                ///< Original expression.
    Role role;                  ///< Possible explanation.
    bool confirmed = false;     ///< Safe to exclude.
    std::uint64_t eligible = 0; ///< Comparable samples.
    std::uint64_t matches = 0;  ///< Observed agreement.
    std::int64_t step = 0;      ///< Step or offset.
    std::uint64_t wraps = 0;    ///< Observed rollovers.
    std::string basis;          ///< Measured property.
    std::uint32_t width = 1;    ///< Actual role width.
};

/// Directed derivations. A binary operand can be literal or another field.
enum class Operation
{
    Equal,       ///< Copy.
    Add,         ///< Addition.
    Multiply,    ///< Product.
    Xor,         ///< Bitwise exclusive or.
    Mask,        ///< Bitwise intersection.
    Shift,       ///< Logical right shift.
    Delta,       ///< Equal adjacent deltas.
    RecordLength ///< Size plus adjustment.
};

/// Separate in-sample fit from subsequent attempts to falsify a rule.
struct Dependency
{
    std::size_t id = 0;              ///< One-based scope ID.
    Field output;                    ///< Derived value.
    Operation operation{};           ///< Observed mapping.
    std::optional<Field> input;      ///< First operand.
    std::optional<Field> other;      ///< Second operand.
    std::int64_t constant = 0;       ///< Literal operand.
    std::uint64_t modulus = 0;       ///< Zero for exact math.
    std::string domain;              ///< Length interpretation.
    std::uint64_t eligible = 0;      ///< Discovery pairs.
    std::uint64_t matched = 0;       ///< Discovery successes.
    std::uint64_t checks = 0;        ///< Hold-out pairs.
    std::uint64_t hits = 0;          ///< Hold-out successes.
    std::vector<ByteRange> failures; ///< Contrary records.
};

/// Order statistics computed only within continuous known sequences.
struct Recurrence
{
    std::uint64_t runs = 0;                    ///< Contiguous runs.
    std::uint64_t segments = 0;                ///< Independent sequences.
    std::uint64_t timedSegments = 0;           ///< Used capture times.
    std::uint64_t reappearances = 0;           ///< Returns after absence.
    double meanRunLength = 0;                  ///< Messages per run.
    double medianRunLength = 0;                ///< Empirical median.
    std::uint64_t maximumRunLength = 0;        ///< Longest run.
    std::optional<double> recurrence;          ///< Fraction of returns.
    std::optional<double> transitionRate;      ///< Changed adjacent codes.
    std::optional<double> positionCorrelation; ///< Within-segment eta².
    std::optional<double> temporalCoverage;    ///< Occupied time bins.
    std::uint32_t period = 0;                  ///< Most predictive lag.
    double periodicity = 0;                    ///< Agreement at that lag.
};

/// A full adjacency count, distinct from a tested relationship.
struct Transition
{
    std::uint32_t from;  ///< Source class.
    std::uint32_t to;    ///< Next class.
    std::uint64_t count; ///< Observed transitions.
    double probability;  ///< Conditional on source.
};

/// Independent structural dimensions, also used by the clustering path.
enum class Dimension
{
    Length,    ///< Logical size.
    Stable,    ///< Repeated bits.
    Variable,  ///< Byte distribution.
    Optional,  ///< Presence or absence.
    Layout,    ///< Delimiters and order.
    Payload,   ///< Entropy and class mix.
    Nested,    ///< Inner child count.
    Constraint ///< Allowed value range.
};

/// One reproducible measurement and its physical input window.
struct Target
{
    Dimension dimension{};       ///< Structural axis.
    Field field;                 ///< Starting position.
    std::uint32_t width = 1;     ///< Window in bytes.
    std::uint32_t parameter = 0; ///< Threshold or mode.

    /// Compare the complete sampling expression.
    auto operator<=>(const Target&) const = default;
};

/// Controlled loss reduction for one independent feature.
struct Separation
{
    Target target;                    ///< Frozen measurement.
    Prediction counts;                ///< Same eligible rows.
    std::optional<double> separation; ///< Relative error drop.
    double rawGain = 0;               ///< Versus pooled mode.
    bool informative = false;         ///< Has baseline errors.
};

/// Compare models with one component removed on identical observations.
struct Ablation
{
    std::vector<Field> components;    ///< In selector order.
    std::vector<std::size_t> types;   ///< Classes without each.
    std::vector<double> reducedGain;  ///< Without component.
    std::vector<double> contribution; ///< Conditional gain.
    std::uint64_t eligible = 0;       ///< Paired evaluations.
    std::size_t fullTypes = 0;        ///< Classes together.
    double fullGain = 0;              ///< All components.
    double incrementalGain = 0;       ///< Over best subset.
    bool conclusive = false;          ///< Adequate support.
};

/// A node in a conditional, potentially asymmetric code tree.
struct Branch
{
    Field field;                  ///< Selector at this level.
    std::uint32_t value = 0;      ///< Value of this node.
    std::uint32_t type = 0;       ///< Nonzero at a leaf.
    std::uint64_t count = 0;      ///< Messages under node.
    std::vector<Branch> children; ///< Next conditional level.
};

/// Repeated confirmation on data excluded from the corresponding fit.
struct ValidationCheck
{
    std::string kind;                   ///< Validation protocol.
    std::string status = "UNAVAILABLE"; ///< Outcome or limitation.
    std::size_t folds = 0;              ///< Nonempty tests.
    std::size_t passed = 0;             ///< Passed tests.
    std::uint64_t records = 0;          ///< Withheld rows.
    std::uint64_t classified = 0;       ///< Frozen known classes.
    Prediction prediction;              ///< Independent hits.
    std::string file;                   ///< External basename.
};

/// Synchronized label randomizations over the frozen search family.
struct PermutationTest
{
    std::size_t trials = 0;                       ///< Actual shuffles.
    std::size_t rows = 0;                         ///< Sampled hold-out.
    std::size_t comparisons = 0;                  ///< Simultaneous tests.
    std::optional<double> observed;               ///< Sample gain.
    std::optional<double> mean;                   ///< Mean null gain.
    std::optional<double> percentile;             ///< Fraction below score.
    std::optional<double> adjustedGain;           ///< Above null mean.
    std::optional<double> pValue;                 ///< Inclusive one-sided.
    std::optional<double> adjustedP;              ///< Max statistic.
    std::string significance = "NOT_ESTABLISHED"; ///< Calibrated finding.
};

/// A preview cell is explicit about missing and opaque symbols.
struct ComparisonCell
{
    std::uint32_t type = 0;    ///< Column class.
    std::uint64_t known = 0;   ///< Measured bytes.
    std::uint64_t missing = 0; ///< Outside record.
    std::uint64_t unknown = 0; ///< Opaque input.
    std::uint8_t value = 0;    ///< Most common byte.
    std::uint8_t mask = 0;     ///< Invariant bits.
    double entropy = 0;        ///< Empirical bits.
};

/// Horizontal comparison of classes at one record-relative position.
struct ColumnComparison
{
    std::size_t offset = 0;            ///< Logical index.
    std::string inference;             ///< Descriptive role.
    std::vector<ComparisonCell> cells; ///< One per class.
};
} // namespace protolens::analysis::message::type
