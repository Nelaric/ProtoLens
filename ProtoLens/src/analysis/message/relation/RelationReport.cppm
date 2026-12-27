// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Describe file-order observations and their negative controls.
 */
export module protolens.analysis.message.relation.report;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.hypothesis;
export import protolens.analysis.message.record;
export import protolens.analysis.message.type.report;

/// Evidence for relationships within one independently framed sequence.
export namespace protolens::analysis::message::relation
{
/// What each eligible opportunity predicts.
enum class Kind
{
    Next,         ///< Immediate successor.
    Follow,       ///< Within a forward window.
    CoOccurrence, ///< Nearby in either order.
    FieldMatch,   ///< Related scalar values.
    Pair,         ///< Unique in both roles.
    Repeat,       ///< Repeated content.
    Sequence,     ///< Recurrent type pattern.
    Contains      ///< Child within a parent.
};

/// Limited family of transformations nominated on training records.
enum class Comparison
{
    ByteEqual,        ///< Same wire order.
    IntegerEqual,     ///< Same decoded value.
    MaskedEqual,      ///< Same selected bits.
    ConstantDelta,    ///< Fixed signed step.
    SequenceIncrement ///< Unit increment.
};

/// Degrees of observed vertices, without inferred business roles.
enum class Cardinality
{
    Unresolved, ///< Too little evidence.
    OneToOne,   ///< Unique in both roles.
    OneToMany,  ///< Multiple targets.
    ManyToOne,  ///< Multiple origins.
    ManyToMany  ///< Both roles collide.
};

/// Strength of content identity required by a repeat rule.
enum class Repeat
{
    Exact,     ///< Full raw equality.
    Logical,   ///< Decoded equality.
    Structural ///< Counter excluded.
};

/// Source and target may store a shared value in different places.
struct CorrelationKey
{
    Field source;            ///< First expression.
    Field target;            ///< Second expression.
    Comparison comparison;   ///< How to compare.
    std::int64_t delta = 0;  ///< Target minus source.
    std::uint64_t rules = 0; ///< Applicable cut rules.

    /**
     * @brief Predict a target including a fixed-width unit-step wrap.
     * @param value Decoded source integer.
     * @return Required target or no representable integer.
     */
    [[nodiscard]] std::optional<std::uint32_t> Expected(std::uint32_t value) const noexcept
    {
        if (comparison == Comparison::SequenceIncrement && source.CounterMaximum() == value &&
            source.CounterMaximum() == target.CounterMaximum())
            return 0;
        if (delta < -static_cast<std::int64_t>(value) || delta > std::numeric_limits<std::uint32_t>::max() - value)
            return {};
        return static_cast<std::uint32_t>(static_cast<std::int64_t>(value) + delta);
    }
};

/// A candidate fixed before the first validation row.
struct RelationRule
{
    Kind kind = Kind::Next;              ///< Predicted relation.
    std::size_t trial = 0;               ///< Frozen type trial.
    std::uint32_t source = 0;            ///< Zero is untyped.
    std::uint32_t target = 0;            ///< Zero is untyped.
    std::uint32_t window = 1;            ///< In complete records.
    std::optional<CorrelationKey> key;   ///< Field comparison.
    std::vector<std::uint32_t> sequence; ///< Ordered type IDs.
    Repeat repeat = Repeat::Exact;       ///< Content equality.
    std::optional<Field> counter;        ///< Excluded counter.
    bool periodic = false;               ///< Short type cycle.
};

/// Physical evidence with both endpoints and optional key locations.
struct RelationExample
{
    ByteRange source;                   ///< Origin message.
    ByteRange target;                   ///< Observed message.
    ByteRange sourceField{};            ///< Source wire bytes.
    ByteRange targetField{};            ///< Target wire bytes.
    std::uint64_t distance = 0;         ///< Absolute ordinal gap.
    std::optional<std::uint32_t> value; ///< Source key.
    std::optional<std::uint32_t> other; ///< Target key.
    std::string reason;                 ///< Counterexample reason.
    bool validation = false;            ///< Held-out origin.
};

/// Keep matching and unique pairing as separate observations.
struct RelationEvidence
{
    Prediction prediction;                            ///< Hits and controls.
    std::uint64_t unique = 0;                         ///< Unique both ways.
    std::uint64_t ambiguous = 0;                      ///< Nonunique sources.
    std::uint64_t unmatched = 0;                      ///< No related target.
    std::uint64_t incomplete = 0;                     ///< Missing context.
    std::uint64_t unknown = 0;                        ///< Unusable values.
    std::uint64_t multipleSources = 0;                ///< Reused targets.
    std::uint64_t multipleTargets = 0;                ///< Reused sources.
    std::uint64_t distinct = 0;                       ///< Different keys.
    bool distinctLimited = false;                     ///< Count is a lower bound.
    std::map<std::uint32_t, std::uint64_t> distances; ///< First matches.
    std::map<std::uint32_t, std::uint64_t> counts;    ///< Targets per origin.
};

/// One tested association and the type models on which it depends.
struct Relationship
{
    std::size_t id = 0;                                ///< Report-local ID.
    std::size_t scopeId = 0;                           ///< Sequence identity.
    std::size_t typeId = 0;                            ///< Partition, if any.
    std::size_t parentTypeId = 0;                      ///< Parent partition.
    std::size_t keyRelationId = 0;                     ///< Matching evidence.
    RelationRule rule;                                 ///< Frozen prediction.
    RelationEvidence discovery;                        ///< Training observations.
    RelationEvidence validation;                       ///< Held-out evidence.
    Cardinality cardinality = Cardinality::Unresolved; ///< Observed degrees.
    Support localSupport = Support::Weak;              ///< Before dependencies.
    Support support = Support::Weak;                   ///< Effective strength.
    std::vector<RelationExample> examples;             ///< Positive evidence.
    std::vector<RelationExample> failures;             ///< Negative evidence.
    std::vector<Question> questions;                   ///< Further checks.
};

/// A self-contained relation report, including local type references.
struct RelationReport
{
    type::TypeReport types;                                 ///< Same per-call analysis.
    MessageStatus status = MessageStatus::InsufficientData; ///< Outcome.
    boundary::SearchSummary search;                         ///< Work accounting.
    std::vector<Relationship> relationships;                ///< Ordered results.
};
} // namespace protolens::analysis::message::relation
