// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Describe repeatable type partitions and alternative selectors.
 */
export module protolens.analysis.message.type.report;

import std;
import protolens.analysis.message.boundary.hypothesis;
export import protolens.analysis.message.boundary.report;
export import protolens.analysis.message.record;

/// Evidence for a local type vocabulary, independent of presentation.
export namespace protolens::analysis::message::type
{
/// Two independent scalars interpreted as a major and minor code.
struct CompositeRule
{
    Field major; ///< Higher-level category.
    Field minor; ///< Category within major.
};

/// Group by logical record size.
struct LengthGroup
{
};

/// A presence test, or equality to a common value at a known position.
struct ShapeTerm
{
    Field field;                           ///< Independent position.
    std::optional<std::uint32_t> expected; ///< Empty tests presence.
};

/// Up to three ordered binary decisions form a structural signature.
struct StructuralRule
{
    std::vector<ShapeTerm> terms; ///< Low bit first.
};

/// Integer, bit and variable fields share one scalar expression.
using TypeRule = std::variant<Field, CompositeRule, LengthGroup, StructuralRule>;

/// A decision always distinguishes unreadable from previously unseen.
enum class Assignment
{
    Assigned,     ///< Discovery vocabulary.
    UnseenValue,  ///< New held-out value.
    MissingField, ///< Too short.
    UnknownValue, ///< Opaque symbol.
    Ambiguous,    ///< Conflicting selectors.
    Unclassified  ///< Invalid or excluded.
};

/// Selector outcome including the physical evidence it used.
struct Selection
{
    Assignment state = Assignment::Unclassified; ///< Decision.
    std::uint64_t value = 0;                     ///< Packed or scalar key.
    std::uint64_t rules = 0;                     ///< Applicable layouts.
    std::array<ByteRange, 3> spans{};            ///< Occupied wire ranges.
    std::uint32_t width = 0;                     ///< First scalar width.

    /**
     * @brief Prevent any selected byte from predicting itself.
     * @param reading Candidate witness from the same row.
     * @return True if byte ranges have a nonempty intersection.
     */
    [[nodiscard]] bool Uses(const Reading& reading) const noexcept;
};

/**
 * @brief Evaluate only the expression, before consulting class labels.
 * @param rule Selector frozen before validation.
 * @param row One projected message.
 * @return Outcome with raw field coordinates.
 */
[[nodiscard]] Selection Select(const TypeRule& rule, const MessageRecord& row);

/// Class correspondence and field statistics for an equivalent rule.
struct RuleEvidence
{
    TypeRule rule;                         ///< Exact expression.
    std::size_t trial = 0;                 ///< Local frozen model.
    std::vector<std::size_t> ruleIds;      ///< Applicable framing.
    std::vector<std::uint64_t> values;     ///< Class ID minus one.
    std::uint64_t observations = 0;        ///< Readable values.
    std::uint64_t distinct = 0;            ///< Discovery vocabulary.
    double entropy = 0;                    ///< Discovery bits.
    double dominantRate = 0;               ///< Modal frequency.
    double singletonRate = 0;              ///< Singleton fraction.
    double repeatRate = 0;                 ///< Repeated fraction.
    double monotonicRate = 0;              ///< Unit steps.
    std::uint64_t wraps = 0;               ///< Counter resets.
    std::array<std::uint64_t, 5> widths{}; ///< Width histogram.
    std::uint64_t wideValidation = 0;      ///< Held-out wide values.
    Support support = Support::Weak;       ///< Field-specific level.
};

/// An inspectable observation with optional raw selector locations.
struct TypeExample
{
    ByteRange range;                       ///< Whole message.
    std::array<ByteRange, 3> fields;       ///< Selected bytes.
    std::string preview;                   ///< Bounded wire hex.
    Assignment state;                      ///< Assignment outcome.
    std::uint64_t value;                   ///< Unseen or known code.
    bool validation = false;               ///< Held-out record.
    ByteRange witnessRange{};              ///< Tested column.
    std::optional<std::uint32_t> expected; ///< Frozen prediction.
    std::optional<std::uint32_t> observed; ///< Actual value.
};

/// An aligned column's modal bits and variation inside a type.
struct Feature
{
    Field field;                ///< Logical position.
    std::uint8_t value;         ///< Most frequent value.
    std::uint8_t mask;          ///< Invariant bits.
    std::uint32_t distinct;     ///< Unique octets.
    std::uint64_t observations; ///< Known symbols.
    double rate;                ///< Modal fraction.
    double entropy;             ///< Bits per byte.
};

/// Child counts in successfully replayed, sampled parents of one type.
struct ChildDistribution
{
    std::size_t scopeId;                           ///< Child interpretation.
    std::map<std::uint32_t, std::uint64_t> counts; ///< Children to parents.
};

/// One observed class, scoped to a particular partition.
struct MessageType
{
    std::uint32_t id = 0;                           ///< One-based type ID.
    std::uint64_t value = 0;                        ///< First rule's value.
    std::uint64_t count = 0;                        ///< Assigned records.
    std::uint64_t validation = 0;                   ///< Held-out members.
    std::uint64_t minimum = 0;                      ///< Logical length.
    std::uint64_t maximum = 0;                      ///< Logical length.
    std::uint64_t total = 0;                        ///< Logical bytes.
    std::map<std::uint64_t, std::uint64_t> lengths; ///< Bounded counts.
    bool lengthsLimited = false;                    ///< More lengths seen.
    std::vector<Feature> stable;                    ///< Invariant positions.
    std::vector<Feature> variable;                  ///< Changing positions.
    std::vector<ChildDistribution> children;        ///< Nested composition.
    std::vector<TypeExample> examples;              ///< Wire samples.
    Support support = Support::Weak;                ///< Class strength.
};

/// A disjoint feature predicted by the frozen partition.
struct TypeValidation
{
    std::optional<Field> witness;     ///< Predicted column.
    bool presence = false;            ///< Predict existence.
    std::uint64_t records = 0;        ///< Held-out rows.
    std::uint64_t classified = 0;     ///< Known classes.
    Prediction predictions;           ///< Compared to length.
    double permutationRate = 0;       ///< Random-label expectation.
    std::uint64_t shiftedTrials = 0;  ///< Neighboring probes.
    std::uint64_t shiftedMatches = 0; ///< Neighboring hits.
    std::uint32_t stableRegions = 0;  ///< Repeated successes.
};

/// All selectors produce identical decisions over the replayed records.
struct TypeHypothesis
{
    std::size_t id = 0;                         ///< Report-local ID.
    std::size_t scopeId = 0;                    ///< Source sequence.
    std::vector<RuleEvidence> rules;            ///< Equivalent selectors.
    std::vector<MessageType> types;             ///< Local classes.
    std::array<std::uint64_t, 6> assignments{}; ///< Counts by outcome.
    TypeValidation validation;                  ///< Held-out checks.
    Support partitionSupport = Support::Weak;   ///< Local strength.
    Support support = Support::Weak;            ///< Capped by framing.
    std::vector<Question> questions;            ///< Discriminating samples.
    std::vector<TypeExample> failures;          ///< Counterexamples.
};

/// Owned analysis output independent of every input and task buffer.
struct TypeReport
{
    boundary::BoundaryReport boundary;                      ///< Original framing.
    MessageStatus status = MessageStatus::InsufficientData; ///< Outcome.
    boundary::SearchSummary search;                         ///< Enumeration budgets.
    std::vector<ScopeInfo> scopes;                          ///< Parentage and hold-outs.
    std::vector<TypeHypothesis> hypotheses;                 ///< Ranked by scope.
};
} // namespace protolens::analysis::message::type
