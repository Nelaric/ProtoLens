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

/// Cross-checks retain the frozen decision even when validation fails.
struct SignalEvidence
{
    std::size_t scopeTrial = 0;              ///< Detector-local reference.
    std::string family;                      ///< PERIODIC or CHECKSUM.
    std::string method;                      ///< Role or algorithm.
    std::string conclusion;                  ///< Post-validation status.
    std::optional<TypeRule> selector;        ///< Periodic expression.
    std::optional<std::uint64_t> identifier; ///< Optional event.
    std::uint64_t period = 0;                ///< In the named units.
    std::string axis;                        ///< Clock or ordinal.
    ByteRange storage{};                     ///< Illustrative raw span.
    std::uint64_t comparable = 0;            ///< Hold-out checks.
    std::uint64_t matched = 0;               ///< Hold-out hits.
    Support support = Support::Weak;         ///< Capped evidence.
    bool confirmed = false;                  ///< Confirmed in discovery.
    std::vector<std::string> reasons;        ///< Ambiguity or rivals.
};

/// Roles and derivations belong to a scope, even with no winning model.
struct Diagnostics
{
    std::size_t scopeId = 0;                              ///< Logical scope.
    Conclusion conclusion = Conclusion::InsufficientData; ///< Local decision.
    std::vector<RoleEvidence> roles;                      ///< Alternative roles.
    std::vector<SignalEvidence> signals;                  ///< Frozen signal results.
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
inline constexpr std::size_t SourceCount = 256;
/// Original views and an additional sparse observation window.
using Sources = std::bitset<SourceCount>;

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
    Assignment state = Assignment::Unclassified;    ///< Decision.
    std::uint64_t value = 0;                        ///< Packed or scalar key.
    std::uint64_t rules = 0;                        ///< Applicable layouts.
    std::array<ByteRange, 3> spans{};               ///< Occupied wire ranges.
    std::uint32_t width = 0;                        ///< First scalar width.
    Sources inputs;                                 ///< Logical source bytes.
    std::array<std::uint32_t, 3> parts{};           ///< Individual codes.
    FieldState failure = FieldState::Known;         ///< Failed scalar read.
    std::array<std::optional<Field>, 3> operands{}; ///< Resolved field anchors.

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
    /// Original one-based sequence position.
    std::uint64_t ordinal = 0;
    /// Primary or validation input index.
    std::uint32_t file = 0;
    /// Immediate enclosing message.
    ByteRange parent{};
    /// Independent failed prediction, if any.
    std::optional<Target> target;
    /// Assigned class, zero if unknown.
    std::uint32_t label = 0;
    /// Component values in evaluation order.
    std::array<std::uint32_t, 3> parts{};
    std::string reason;                             ///< Specific failure kind.
    std::array<std::optional<Field>, 3> operands{}; ///< Per-record operands.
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

/// A discovery column deliberately withheld from independent validation.
struct TargetExclusion
{
    /// Original logical position and dimension.
    Target target;
    /// Overlap, dependency or another failed independence check.
    std::string reason;
    /// Scope-local dependency IDs.
    std::vector<std::size_t> path;
};

/**
 * @brief Streaming count and bounded witnesses for one rule, captured before
 * merging.
 */
struct Failures
{
    std::map<std::string, std::uint64_t> reasons; ///< All events by category.
    /// Distinct affected records.
    std::uint64_t records = 0;
    /// Representative counterexamples.
    std::vector<TypeExample> examples;
};

/// Conditional comparison of a pair against its major field alone.
struct SubtypeContribution
{
    std::map<std::uint32_t, std::uint64_t> support; ///< Per-minor holdout rows.
    std::uint64_t records = 0;                      ///< Unique paired rows.
    Prediction comparison;                          ///< Same targets and rows.

    /**
     * @brief Describe branch support without changing global significance.
     * @return Descriptive evidence, insufficient support or a constant.
     */
    [[nodiscard]] std::string_view Status() const noexcept
    {
        if (support.size() < 2)
            return "CONSTANT";
        if (records < 16 || !comparison.controls ||
            std::ranges::count_if(support, [](const auto& entry) { return entry.second >= 4; }) < 2)
            return "INSUFFICIENT_DATA";
        return comparison.Gain() > 0.02 ? "CONTRIBUTION_OBSERVED" : "NO_INCREMENTAL_GAIN";
    }
};

/**
 * @brief A frozen rule's full decision. A rejected rule can have no
 * published partition.
 */
struct RuleAudit
{
    std::size_t id = 0;      ///< Run-local rule identity.
    std::size_t scopeId = 0; ///< Source scope.
    /// Published partition, if any.
    std::size_t hypothesis = 0;
    /// Parent run's rule, if frozen.
    std::size_t origin = 0;
    /// Original partition before an external split.
    std::size_t parentHypothesis = 0;
    /// Initial max-statistic family across a replay chain.
    std::string comparisonRun;
    Failures primaryFailures;                            ///< Primary sample only.
    std::vector<std::vector<TypeExample>> classExamples; ///< Per-rule class samples.
    std::vector<std::string> columnRoles;                ///< Per-rule comparison.
    std::uint64_t predictionRules = 0;                   ///< Common target mask.
    std::vector<double> reducedHits;                     ///< Raw ablation hits.
    /// Accumulated independent captures, kept on subsequent replays.
    Failures externalFailures;
    /// Discovered, requested or control.
    std::string purpose;
    /// Accepted, rejected, inconclusive or not evaluated.
    std::string disposition;
    std::string stage; ///< Last completed stage.
    /// Independent selector-level evidence.
    RuleEvidence rule;
    /// Rule-specific measurements.
    TypeValidation validation;
    Recurrence order;                           ///< Temporal behavior.
    std::array<std::uint64_t, 7> assignments{}; ///< All assignment states.
    std::vector<TargetExclusion> excluded;      ///< Independence audit.
    /// Failed assignments and predictions.
    Failures failures;
    /// Independent contribution of the minor value under each major code.
    std::map<std::uint32_t, SubtypeContribution> branches;
    /// Per-phase residual measurements, when requested.
    std::vector<Prediction> phases;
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
    /// Pre-merge validation records and explicit rejections.
    std::vector<RuleAudit> audits;
    std::vector<Diagnostics> diagnostics;     ///< Per-scope evidence.
    std::vector<std::string> files;           ///< Ordered input names.
    std::vector<std::uint64_t> contextRanges; ///< Metadata line counts.
};
} // namespace protolens::analysis::message::type
