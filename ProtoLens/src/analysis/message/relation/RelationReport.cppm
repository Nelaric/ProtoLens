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

/// Exact affine prediction learned only from discovery positions.
struct Progression
{
    std::uint32_t intercept = 0; ///< Value at ordinal zero.
    std::uint32_t step = 0;      ///< Increment per record.
    std::uint32_t mask = 0;      ///< Full-width wrap mask.

    /**
     * @brief Predict in the original record sequence, including gaps.
     * @param ordinal Zero-based position within one continuous segment.
     * @return Predicted fixed-width value after wrap.
     */
    [[nodiscard]] std::uint32_t Predict(std::uint64_t ordinal) const noexcept
    {
        return static_cast<std::uint32_t>(intercept + step * ordinal) & mask;
    }
};

/// Competing target schedules learned exclusively from discovery.
struct Schedule
{
    std::vector<std::uint32_t> phases;          ///< Frozen ordinal modes.
    std::vector<std::uint32_t> sourceKeys;      ///< Repeated source keys.
    std::vector<std::uint32_t> targetKeys;      ///< Repeated target keys.
    std::vector<std::uint32_t> secondarySource; ///< Second key modes.
    std::vector<std::uint32_t> secondaryTarget; ///< Second key modes.
    std::uint64_t period = 0;                   ///< Individual event period.
    std::uint64_t phase = 0;                    ///< Target phase.
    std::uint64_t nanoseconds = 0;              ///< Timed event period.
    std::uint64_t epoch = 0;                    ///< Observed clock origin.
    std::uint64_t tolerance = 0;                ///< Accepted jitter.
    std::vector<Progression> counters;          ///< Paired progressions.
    SequenceKey sequence;                       ///< Valid epoch scope.
};

/// A bounded predicate resolved only against a real message.
struct EndpointGuard
{
    /// Optional payload scalar.
    std::optional<Field> field;
    /// Required masked value.
    std::optional<std::uint32_t> value;
    /// Test physical absence.
    bool absent = false;
    /// Explicit capture label.
    std::string direction;
    /// Requested class membership.
    std::vector<std::uint32_t> categories;
    /// Confirmed ordinal cycle.
    std::uint32_t period = 0;
    /// Required zero-based phase.
    std::uint32_t phase = 0;
};

/// A candidate fixed before the first validation row.
struct RelationRule
{
    Kind kind = Kind::Next;                  ///< Predicted relation.
    std::size_t trial = 0;                   ///< Frozen type trial.
    std::uint32_t source = 0;                ///< Zero is untyped.
    std::uint32_t target = 0;                ///< Zero is untyped.
    std::uint32_t window = 1;                ///< In complete records.
    std::optional<CorrelationKey> key;       ///< Field comparison.
    std::vector<std::uint32_t> sequence;     ///< Ordered type IDs.
    Repeat repeat = Repeat::Exact;           ///< Content equality.
    std::optional<Field> counter;            ///< Excluded counter.
    bool periodic = false;                   ///< Competing schedule.
    Schedule schedule;                       ///< Frozen controls.
    std::optional<CorrelationKey> secondary; ///< Tuple conjunction.
    std::uint32_t fixedDistance = 0;         ///< Discovery mode.
    /// Frozen file replay bit.
    std::uint32_t cut = 0;
    EndpointGuard sourceCondition; ///< Source predicate.
    EndpointGuard targetCondition; ///< Target predicate.

    /**
     * @brief Check origin class membership before applying scalar predicates.
     * @param label Observed class, zero for the untyped lane.
     * @return True for a category covered by this rule.
     */
    [[nodiscard]] bool From(std::uint32_t label) const noexcept
    {
        return sourceCondition.categories.empty() ? label == source
                                                  : std::ranges::contains(sourceCondition.categories, label);
    }

    /**
     * @brief Check destination membership in the same frozen vocabulary.
     * @param label Observed destination label.
     * @return True if the destination is a candidate.
     */
    [[nodiscard]] bool To(std::uint32_t label) const noexcept
    {
        return targetCondition.categories.empty() ? label == target
                                                  : std::ranges::contains(targetCondition.categories, label);
    }

    /**
     * @brief Identify lanes where a row may occupy both endpoint roles.
     * @return True for at least one shared class.
     */
    [[nodiscard]] bool SharedRole() const noexcept
    {
        return To(source) || std::ranges::any_of(sourceCondition.categories, [this](auto c) { return To(c); });
    }
};

/// Original coordinates for an observed endpoint.
struct Endpoint
{
    /// One-based record number.
    std::uint64_t ordinal = 0;
    /// Enclosing raw record.
    ByteRange parent{};
    /// Actual metadata.
    RecordContext context;
    /// Assigned class if known.
    std::uint32_t label = 0;
    /// Secondary key location.
    ByteRange secondField{};
    /// Second component.
    std::optional<std::uint32_t> second;
};
/// One competing source or destination within the same window.
struct Contender
{
    /// Original sequence position.
    std::uint64_t ordinal = 0;
    /// Raw message range.
    ByteRange raw{};
    /// Reason it matters.
    std::string reason;
    /// Actual key value.
    std::optional<std::uint32_t> value;
};
/// Interpretation of one indexed origin.
enum class Outcome : std::uint8_t
{
    Other,      ///< Not eligible.
    Matched,    ///< Known match.
    Ambiguous,  ///< Competing match.
    Missed,     ///< Known failure.
    Unknown,    ///< Key unknown.
    Incomplete, ///< Window clipped.
    Filtered    ///< Guard did not apply.
};

/// Per-origin disposition for exact cross-rule comparisons.
struct Decision
{
    /// Source number.
    std::uint64_t ordinal = 0;
    /// First matching target.
    std::uint64_t target = 0;
    /// Relative target bit set.
    std::uint64_t targets = 0;
    /// Sequence start ordinal.
    std::uint64_t segment = 0;
    /// Held-out origin.
    bool validation = false;
    /// No competitor.
    bool unique = false;
    /// Capture index.
    std::uint32_t file = 0;
    /// Outcome code.
    Outcome state = Outcome::Other;
    std::uint32_t sourceClass = 0; ///< Actual source.
    std::uint32_t targetClass = 0; ///< Actual first hit.
};
/// Outcomes for a contiguous block, session or sender.
struct Stratum
{
    /// Comparable origins.
    std::uint64_t eligible = 0;
    /// Origins with hits.
    std::uint64_t matched = 0;
    /// Resolved origins.
    std::uint64_t unique = 0;
    /// Negative controls.
    std::uint64_t controls = 0;
    /// Matched controls.
    std::uint64_t background = 0;
    /// Paired controls.
    std::uint64_t pairedBackground = 0;
};
/// Unique pair metadata without assumed business roles.
struct Timings
{
    /// Equal directions.
    std::uint64_t same = 0;
    /// Different directions.
    std::uint64_t opposite = 0;
    /// Missing direction.
    std::uint64_t unknown = 0;
    /// Missing timestamps.
    std::uint64_t missing = 0;
    /// Clock reversals.
    std::uint64_t negative = 0;
    /// Nonnegative deltas.
    std::uint64_t comparable = 0;
    /// Observed lower bound.
    std::uint64_t minimum = 0;
    /// Observed upper bound.
    std::uint64_t maximum = 0;
    /// Bounded delta sample in nanoseconds.
    std::vector<std::uint64_t> sample;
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
    Endpoint from;                      ///< Origin identity.
    Endpoint to;                        ///< Destination identity.
    std::vector<Contender> competitors; ///< Local alternatives.
    std::size_t id = 0;                 ///< M or X reference.
    bool failure = false;               ///< Negative sample.
    bool unique = false;                ///< Resolved if keyed.
};

/// Keep matching and unique pairing as separate observations.
struct RelationEvidence
{
    Prediction prediction;                        ///< Hits and controls.
    Prediction counter;                           ///< Ordinal baseline.
    bool sameOrigins = false;                     ///< Paired control sample.
    Prediction scheduled;                         ///< Same-origin baseline.
    std::uint64_t edgeCount = 0;                  ///< All matching edges.
    std::uint64_t eligibleTargets = 0;            ///< Full inverse windows.
    std::uint64_t orphanTargets = 0;              ///< No possible origin.
    std::uint64_t unknownTargets = 0;             ///< Opaque inverse windows.
    std::uint64_t incompleteTargets = 0;          ///< Clipped inverse windows.
    std::uint64_t notApplicable = 0;              ///< Predicate false.
    std::uint64_t conditionHits = 0;              ///< Hits outside condition.
    std::uint64_t controlOnlyHits = 0;            ///< Same-row observed hits.
    std::map<std::string, std::uint64_t> reasons; ///< Event totals.
    std::map<std::string, Stratum> strata;        ///< Group validation.
    Timings timing;                               ///< Pair metadata.
    std::uint64_t checksumPairs = 0;              ///< Comparable outputs.
    std::uint64_t checksumEqual = 0;              ///< Equal checks only.

    /**
     * @brief Measure incremental gain over available competitors.
     * @return Smaller of unconditional and schedule-adjusted gain.
     */
    [[nodiscard]] double IndependentGain() const noexcept
    {
        double gain = prediction.Gain();
        if (sameOrigins && prediction.controls)
            gain = std::min(gain, Rate(controlOnlyHits, prediction.controls) -
                                      Rate(prediction.background, prediction.controls));
        if (counter.eligible >= 8)
            gain = std::min(gain, counter.Gain());
        return scheduled.eligible >= 8 ? std::min(gain, scheduled.Gain()) : gain;
    }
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

/// Permutation results on common, frozen test families.
struct Significance
{
    /// Completed randomizations.
    std::uint32_t trials = 0;
    /// Sampled opportunities.
    std::uint32_t rows = 0;
    /// Simultaneous comparisons.
    std::uint32_t family = 0;
    /// Exchangeability scheme.
    std::string familyKey;
    /// Statistic on the sample.
    std::optional<double> observed;
    /// Randomized mean.
    std::optional<double> mean;
    /// Fraction strictly below.
    std::optional<double> percentile;
    /// Centered gain.
    std::optional<double> gain;
    /// Tail probability.
    std::optional<double> p;
    /// Family-wise probability.
    std::optional<double> adjusted;
    /// Missing test explanation.
    std::string reason;
};
/// One newly evaluated capture, isolated from primary evidence.
struct External
{
    /// One-based file number.
    std::size_t file = 0;
    /// Complete framing status.
    std::string framing;
    /// Frozen type usability.
    std::string types;
    /// Association outcome.
    std::string status;
    /// Independent observations.
    RelationEvidence stats;
    /// Retained matches.
    std::vector<RelationExample> examples;
    /// Retained conflicts.
    std::vector<RelationExample> failures;
    /// Reverse windows with no possible source.
    std::vector<RelationExample> orphans;
    /// For bounded comparisons.
    std::vector<Decision> decisions;
    /// Partial instance index.
    bool limited = false;
};
/// Measurements compared over common origins.
struct Contrast
{
    /// Ordered or ablated rival.
    std::string kind;
    /// Tested record horizon.
    std::uint32_t window = 0;
    /// Shared origins.
    std::uint64_t common = 0;
    /// Same unique targets.
    std::uint64_t same = 0;
    /// Different targets.
    std::uint64_t different = 0;
    /// Unique only in reference.
    std::uint64_t left = 0;
    /// Unique only in rival.
    std::uint64_t right = 0;
    std::uint64_t leftEligible = 0;  ///< Full left sample.
    std::uint64_t rightEligible = 0; ///< Full right sample.
    std::uint64_t leftEdges = 0;     ///< Left predictions.
    std::uint64_t rightEdges = 0;    ///< Right predictions.
    bool broken = false;             ///< New disagreement.
    /// Equal decisions.
    std::uint64_t identical = 0;
    /// Full minus rival hits.
    std::int64_t hitChange = 0;
    /// Removed ambiguities.
    std::int64_t ambiguityChange = 0;
    /// New unmatched sources.
    std::uint64_t newlyMissed = 0;
    /// New uncovered targets.
    std::uint64_t newlyOrphaned = 0;
    /// Partial comparison.
    bool limited = false;
    /// Discriminating samples.
    std::vector<Decision> disagreements;
    /// All rival observations.
    Stratum totals;
};

/// Outcome of one independent check or exploratory stability test.
struct Validation
{
    /// Test protocol.
    std::string kind;
    /// Outcome or limitation.
    std::string status = "UNAVAILABLE";
    /// Comparable origins.
    std::uint64_t eligible = 0;
    /// Successful predictions.
    std::uint64_t matched = 0;
    /// Comparable groups.
    std::size_t folds = 0;
    /// Successful groups.
    std::size_t passed = 0;
    /// Previously unseen groups.
    std::size_t unseen = 0;
    /// Independent test split.
    bool independent = false;
    /// Conditioning method.
    std::string basis;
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
    std::size_t origin = 0;                            ///< Parent association.
    std::size_t group = 0;                             ///< Competing group.
    std::string key;                                   ///< Cross-run identity.
    std::string disposition;                           ///< Formal rule decision.
    std::string purpose;                               ///< Nomination source.
    std::string rejection;                             ///< Explicit exclusion.
    std::size_t firstFact = 0;                         ///< Initial evidence ID.
    std::vector<Decision> decisions;                   ///< Bounded index.
    bool limited = false;                              ///< Incomplete index.
    std::vector<External> external;                    ///< Per-file verification.
    std::vector<Validation> checks;                    ///< Reconstructed tests.
    std::vector<Contrast> contrasts;                   ///< Controlled alternatives.
    std::vector<RelationExample> orphans;              ///< Uncovered targets.
    std::vector<RelationExample> traces;               ///< Requested records.
    std::uint64_t traceTotal = 0;                      ///< Matching events.
    Significance significance;                         ///< Frozen calibration.
    std::size_t upstreamRule = 0;                      ///< Local type rule ID.
};

/// Rules making related predictions over one type vocabulary.
struct ComparisonGroup
{
    /// One-based relation IDs.
    std::vector<std::size_t> members;
    /// Preferred member.
    std::size_t representative = 0;
    /// Comparison summary.
    std::string decision;
};
/// Observed path or fan inside a single original sequence.
struct Transaction
{
    /// Local sequence identity.
    std::size_t scope = 0;
    /// Local type partition.
    std::size_t type = 0;
    /// Original capture index.
    std::uint32_t file = 0;
    /// Contributing rules.
    std::vector<std::size_t> links;
    /// Original record numbers.
    std::vector<std::uint64_t> records;
    /// Aligned message classes.
    std::vector<std::uint32_t> classes;
    /// Shape without semantics.
    std::string pattern;
    /// Complete or ambiguous.
    std::string status;
    /// Weakest underlying edge.
    Support support = Support::Weak;
    /// Held-out path.
    bool validation = false;
};
/// One measured fact in a relationship decision.
struct EvidenceItem
{
    /// Machine-readable reason.
    std::string code;
    /// Pro, con or missing.
    std::string direction;
    /// Evidence producer.
    std::string source;
    /// Decision consequence.
    std::string effect;
    /// Related signal or object.
    std::string reference;
    /// Actual measurement.
    std::optional<double> observed;
    /// Expected boundary.
    std::optional<double> threshold;
};
/// Registered operation with no executable free-form text.
struct FollowUp
{
    /// Operation identifier.
    std::string kind;
    /// Relationship number.
    std::size_t target = 0;
    /// Competing relationship.
    std::size_t rival = 0;
    /// Triggering fact.
    std::string reason;
    /// Relative priority.
    std::string priority = "MEDIUM";
    /// Expected work.
    std::string cost = "LOW";
    /// Prerequisites.
    std::string state = "READY";
    /// Discriminating outcome.
    std::string observation;
    /// Upstream object.
    std::string reference;
    /// Bounded test to execute.
    std::optional<RelationRule> proposal;
};
/// Specific record or page to materialize during streaming.
struct TraceRequest
{
    /// Zero-based capture.
    std::uint32_t file = 0;
    /// One-based source or target.
    std::uint64_t ordinal = 0;
    /// First event to include.
    std::uint64_t offset = 0;
    /// Number of extra samples.
    std::size_t limit = 0;
    /// Match or failure class.
    std::string filter;
};
/// Bounded replay of one saved relationship on a selected capture.
struct TracePage
{
    /// Actual rows replayed.
    std::uint64_t records = 0;
    /// All applicable events.
    std::uint64_t total = 0;
    /// Requested slice.
    std::vector<RelationExample> events;
};

/// One operation resolved against a type or relation run.
struct Request
{
    /// Explicit hypothesis.
    std::optional<RelationRule> selector;
    /// Frozen association.
    std::size_t verify = 0;
    /// Follow-up operation.
    std::size_t action = 0;
    /// Parent vocabulary ID.
    std::string parentType;
    /// Enclosing scope if bound.
    std::size_t parentScope = 0;
    /// Registered refinement.
    std::string operation;
    /// Original frozen result.
    const Relationship* previous = nullptr;
    /// Underlying observations of a selected pair.
    const Relationship* underlying = nullptr;
    /// On-demand trace settings.
    TraceRequest trace;
    /// Selected vocabulary.
    bool typed = false;
    /// Append-only validation.
    bool incremental = false;
    /// Post-selection change.
    bool exploratory = false;
    /// Compare several horizons.
    bool windows = false;
};

/// Independent relationship findings, owned by an immutable snapshot.
struct Findings
{
    /// Original run for a supplied partition.
    std::string sourceRun;
    /// Frozen type reference in the source run.
    std::string sourceType;
    std::string typeRun;                                    ///< Upstream run identity.
    std::string conclusion;                                 ///< Association conclusion.
    std::string mode;                                       ///< Actual operation.
    std::string action;                                     ///< Applied suggestion.
    std::uint64_t primaryReplayed = 0;                      ///< Observed main rows.
    std::uint64_t generated = 0;                            ///< Global candidates.
    std::size_t parentScope = 0;                            ///< Optional enclosing scope.
    bool targeted = false;                                  ///< Single rule or family.
    bool reused = false;                                    ///< Retained primary scores.
    std::map<std::string, std::uint64_t> rejections;        ///< Early exclusions.
    std::vector<ComparisonGroup> groups;                    ///< Overlap groups.
    std::vector<Transaction> transactions;                  ///< Observed paths.
    bool transactionLimit = false;                          ///< Graph incomplete.
    std::vector<std::vector<EvidenceItem>> facts;           ///< Indexed explanations.
    std::vector<FollowUp> actions;                          ///< Ranked suggestions.
    MessageStatus status = MessageStatus::InsufficientData; ///< Outcome.
    boundary::SearchSummary search;                         ///< Work accounting.
    std::vector<Relationship> relationships;                ///< Ordered results.
};
/// Complete analysis for callers that do not retain a snapshot.
struct RelationReport : Findings
{
    type::TypeReport types; ///< Same per-call analysis.
};
} // namespace protolens::analysis::message::relation
