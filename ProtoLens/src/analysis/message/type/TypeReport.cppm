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
export import protolens.analysis.message.type.evidence;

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

/// An exact unsigned network-order sequence of two to eight bytes.
struct ByteSequence
{
    Field start;         ///< First octet.
    std::uint32_t width; ///< Number of octets.
};

/// An exact UTF-8 vocabulary terminated by a known delimiter.
struct StringToken
{
    Field start;                     ///< First character.
    std::vector<std::string> tokens; ///< One-based token IDs.
};

/// Monotone buckets separated by gaps in discovery values.
struct EnumRange
{
    Field field;                      ///< Numeric expression.
    std::vector<std::uint32_t> upper; ///< Inclusive cut points.
};

/// Pick an optional field, or a different field in the other branch.
struct ConditionalField
{
    Field guard;                    ///< Conditional code.
    std::uint32_t expected;         ///< Matches true branch.
    Field present;                  ///< True branch.
    std::optional<Field> alternate; ///< False branch.
};

/// How a prefix determines the location of the next code.
enum class Skip
{
    Length, ///< Counted prefix.
    Token,  ///< Delimited prefix.
    Varint  ///< Actual encoded width.
};

/// A code following a variable-sized prefix.
struct VariableOffset
{
    Field prefix;  ///< Length or first byte.
    Skip skip;     ///< Skip convention.
    int extra = 0; ///< Additional displacement.
};

/// Each major code can select a different subtype location.
struct Hierarchy
{
    Field major;                             ///< Top-level field.
    Field minor;                             ///< Default second level.
    std::map<std::uint32_t, Field> branches; ///< Per-major overrides.
    std::optional<Field> leaf;               ///< Optional third level.
};

/// Frozen representative rows and a rejection radius for new layouts.
struct Clusters
{
    std::vector<Target> features;                    ///< Structural inputs.
    std::vector<std::vector<std::uint64_t>> medoids; ///< Training prototypes.
    double radius = 0;                               ///< Outlier threshold.
    double stability = 0;                            ///< Split-sample agreement.
    double separation = 0;                           ///< Training separation.
    double coherence = 0;                            ///< Adjusted pair agreement.
};

/// A selector is immutable during verification, including dictionaries.
using TypeRule = std::variant<Field, CompositeRule, LengthGroup, StructuralRule, ByteSequence, StringToken, EnumRange,
                              ConditionalField, VariableOffset, Hierarchy, Clusters>;

/**
 * @brief Return a stable diagnostic code for a nuisance role.
 * @param role Detected alternative explanation.
 * @return Uppercase machine-readable tag.
 */
[[nodiscard]] std::string_view RoleCode(Role role) noexcept;

/// A bounded audit trail keeps counts even after example truncation.
struct CandidateDecision
{
    std::string stage;                     ///< Processing phase.
    std::string disposition;               ///< Selection outcome.
    std::string reason;                    ///< Machine-readable reason.
    std::uint64_t count = 0;               ///< Decisions in bucket.
    std::vector<TypeRule> examples;        ///< Representative rules.
    std::vector<std::size_t> dependencies; ///< Relevant edge IDs.
    std::vector<Ablation> ablations;       ///< Paired removals.
};

/// Roles and derivations belong to a scope, even with no winning model.
struct Diagnostics
{
    std::size_t scopeId = 0;                              ///< Logical scope.
    Conclusion conclusion = Conclusion::InsufficientData; ///< Local decision.
    std::vector<RoleEvidence> roles;                      ///< Alternative roles.
    std::vector<Dependency> dependencies;                 ///< Discovery equations.
    std::vector<CandidateDecision> decisions;             ///< Bounded ledger.
    std::vector<std::string> limits;                      ///< Unfinished work.

    /**
     * @brief Record an outcome without unbounded per-proposal storage.
     * @param stage Search phase.
     * @param disposition Treatment of this proposal.
     * @param reason Stable cause.
     * @param rule Expression considered.
     * @param edges Derivations responsible for this outcome.
     * @return Bucket valid until the next record operation.
     */
    CandidateDecision& Record(std::string_view stage, std::string_view disposition, std::string_view reason,
                              const TypeRule& rule, std::span<const std::size_t> edges = {});
};

/// Logical input positions used by a measurement or selector.
using Sources = std::bitset<128>;

/// Record length is independent of every physical byte until derived.
inline constexpr std::size_t SizeSource = 127;
/// Nested partitioning also depends on its physical child bytes.
inline constexpr std::size_t ChildSource = 126;

/// One measured feature and its wire and logical footprint.
struct Measurement
{
    std::uint64_t value = 0; ///< Discrete observation.
    std::uint64_t rules = 0; ///< Valid framing bits.
    ByteRange raw{};         ///< Physical footprint.
    Sources inputs;          ///< Logical footprint.
};

/**
 * @brief Track physical provenance across all anchor alternatives.
 * @param row One message.
 * @param reading Resolved field in the same message.
 * @return Input bits for the observed logical bytes.
 */
[[nodiscard]] Sources Inputs(const MessageRecord& row, const Reading& reading) noexcept;

/**
 * @brief Measure one feature, preserving unknown and absent states.
 * @param row Projected message.
 * @param target Frozen feature.
 * @return Observation or no usable measurement.
 */
[[nodiscard]] std::optional<Measurement> Measure(const MessageRecord& row, const Target& target);

/**
 * @brief Read an exact bounded token delimited by punctuation or space.
 * @param row Projected message.
 * @param start First octet.
 * @return Valid nonempty UTF-8 token or no token.
 */
[[nodiscard]] std::optional<std::string> Token(const MessageRecord& row, Field start);

/**
 * @brief Compare two observed layouts in the same feature space.
 * @param features Frozen feature list.
 * @param left Observations corresponding to features.
 * @param right Second layout in the same order.
 * @pre Each layout contains one value per feature.
 * @return Normalized distance in the closed unit interval.
 */
[[nodiscard]] double Distance(std::span<const Target> features, std::span<const std::uint64_t> left,
                              std::span<const std::uint64_t> right);

/// A decision always distinguishes unreadable from previously unseen.
enum class Assignment
{
    Assigned,     ///< Discovery vocabulary.
    UnseenValue,  ///< New held-out value.
    MissingField, ///< Too short.
    UnknownValue, ///< Opaque symbol.
    Ambiguous,    ///< Conflicting selectors.
    Unclassified, ///< Invalid or excluded.
    NotApplicable ///< Inactive branch.
};

/// Selector outcome including the physical evidence it used.
struct Selection
{
    Assignment state = Assignment::Unclassified; ///< Decision.
    std::uint64_t value = 0;                     ///< Packed or scalar key.
    std::uint64_t rules = 0;                     ///< Applicable layouts.
    std::array<ByteRange, 3> spans{};            ///< Occupied wire ranges.
    std::uint32_t width = 0;                     ///< First scalar width.
    Sources inputs;                              ///< Logical source bytes.
    std::array<std::uint32_t, 3> parts{};        ///< Individual codes.

    /**
     * @brief Prevent any selected byte from predicting itself.
     * @param reading Candidate witness from the same row.
     * @return True if byte ranges have a nonempty intersection.
     */
    [[nodiscard]] bool Uses(const Reading& reading) const noexcept;

    /**
     * @brief Check overlap with a possibly noncontiguous observation.
     * @param observation Measurement in the same physical message.
     * @return True for a shared logical or physical input.
     */
    [[nodiscard]] bool Uses(const Measurement& observation) const noexcept;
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
    TypeRule rule;                          ///< Exact expression.
    std::size_t trial = 0;                  ///< Local frozen model.
    std::vector<std::size_t> ruleIds;       ///< Applicable framing.
    std::vector<std::uint64_t> values;      ///< Class ID minus one.
    std::uint64_t observations = 0;         ///< Readable values.
    std::uint64_t distinct = 0;             ///< Discovery vocabulary.
    double entropy = 0;                     ///< Discovery bits.
    double dominantRate = 0;                ///< Modal frequency.
    double singletonRate = 0;               ///< Singleton fraction.
    double repeatRate = 0;                  ///< Repeated fraction.
    double monotonicRate = 0;               ///< Unit steps.
    std::uint64_t wraps = 0;                ///< Counter resets.
    std::array<std::uint64_t, 32> widths{}; ///< Width histogram.
    std::uint64_t wideValidation = 0;       ///< Held-out wide values.
    Support support = Support::Weak;        ///< Field-specific level.
    std::vector<Role> roles;                ///< Nonexclusive risks.
    std::vector<std::size_t> dependencies;  ///< Scope equation IDs.
    std::vector<std::string> reasons;       ///< Decision rationale.
    double penalty = 0;                     ///< Complexity and risk.
    std::optional<Ablation> ablation;       ///< Paired removals.
    std::vector<ValidationCheck> external;  ///< Per-rule file tests.
    std::optional<double> clusterAgreement; ///< Structural cross-check.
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
    std::optional<std::uint64_t> expected; ///< Frozen prediction.
    std::optional<std::uint64_t> observed; ///< Actual value.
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
    Recurrence order;                               ///< Within-type recurrence.
};

/// A disjoint feature predicted by the frozen partition.
struct TypeValidation
{
    std::optional<Field> witness;        ///< Predicted column.
    bool presence = false;               ///< Predict existence.
    std::uint64_t records = 0;           ///< Held-out rows.
    std::uint64_t applicable = 0;        ///< Including unknowns.
    std::uint64_t classified = 0;        ///< Known classes.
    Prediction predictions;              ///< Compared to length.
    double permutationRate = 0;          ///< Random-label expectation.
    std::uint64_t shiftedTrials = 0;     ///< Neighboring probes.
    std::uint64_t shiftedMatches = 0;    ///< Neighboring hits.
    std::uint32_t stableRegions = 0;     ///< Repeated successes.
    std::vector<Separation> structural;  ///< Disjoint target tests.
    std::size_t independentTargets = 0;  ///< Useful targets.
    std::uint64_t independentRows = 0;   ///< Unique eligible rows.
    double independentGain = 0;          ///< Controlled improvement.
    double rawGain = 0;                  ///< Uncontrolled gain.
    Prediction aggregate;                ///< All disjoint tests.
    PermutationTest permutation;         ///< Randomized controls.
    std::vector<ValidationCheck> checks; ///< Frozen split results.
};

/// All selectors produce identical decisions over the replayed records.
struct TypeHypothesis
{
    std::size_t id = 0;                         ///< Report-local ID.
    std::size_t scopeId = 0;                    ///< Source sequence.
    std::vector<RuleEvidence> rules;            ///< Equivalent selectors.
    std::vector<MessageType> types;             ///< Local classes.
    std::array<std::uint64_t, 7> assignments{}; ///< Counts by outcome.
    TypeValidation validation;                  ///< Held-out checks.
    Support partitionSupport = Support::Weak;   ///< Local strength.
    Support support = Support::Weak;            ///< Capped by framing.
    std::vector<Question> questions;            ///< Discriminating samples.
    std::vector<TypeExample> failures;          ///< Counterexamples.
    Recurrence order;                           ///< Segmented order.
    std::vector<Transition> transitions;        ///< All observed pairs.
    std::vector<ColumnComparison> comparison;   ///< Horizontal preview.
    std::vector<Branch> hierarchy;              ///< Major and minor tree.
    bool levelAmbiguous = false;                ///< Unresolved direction.
    bool selectorAmbiguous = false;             ///< Equivalent locations.
    bool implicit = false;                      ///< No explicit code.
};

/// Owned analysis output independent of every input and task buffer.
struct TypeReport
{
    boundary::BoundaryReport boundary;                      ///< Original framing.
    MessageStatus status = MessageStatus::InsufficientData; ///< Outcome.
    boundary::SearchSummary search;                         ///< Enumeration budgets.
    std::vector<ScopeInfo> scopes;                          ///< Parentage and hold-outs.
    std::vector<TypeHypothesis> hypotheses;                 ///< Ranked by scope.
    Conclusion conclusion = Conclusion::InsufficientData;   ///< Global finding.
    std::vector<Diagnostics> diagnostics;                   ///< Per-scope evidence.
    std::vector<std::string> files;                         ///< Ordered input names.
    std::vector<std::uint64_t> contextRanges;               ///< Metadata line counts.
};
} // namespace protolens::analysis::message::type
