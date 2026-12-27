// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Describe byte, record and timestamp schedules independently.
 */
export module protolens.analysis.message.periodic.report;

import std;
export import protolens.analysis.message.record;
export import protolens.analysis.message.validation;
export import protolens.analysis.message.type.report;

export namespace protolens::analysis::message::periodic
{
/// Period units are explicit. Wall time is never inferred from order.
enum class Axis
{
    ByteOffset,    ///< Physical octets.
    RecordOrdinal, ///< Consecutive records.
    Timestamp      ///< Unix nanoseconds.
};

/// A repeatable prediction need not establish identifier semantics.
enum class Kind
{
    ByteMarker,           ///< Repeated raw marker.
    ValueCycle,           ///< Value by slot.
    IdentifierOccurrence, ///< Event for a single ID.
    TimeSchedule,         ///< Timed ID events.
    ModularCounter,       ///< Wrapping sequence.
    CounterProjection,    ///< Changing subset.
    InterleavedSequence,  ///< Lanes or stepped IDs.
    RepeatingBlock,       ///< Repeated subruns.
    HierarchicalCycle     ///< Joint slot families.
};

/// Single-lag agreement computed inside uninterrupted sequences.
struct Lag
{
    std::uint64_t period = 0;         ///< Compared distance.
    std::uint64_t pairs = 0;          ///< Eligible endpoints.
    std::uint64_t equal = 0;          ///< Equal values.
    double background = 0;            ///< Marginal coincidence.
    double gain = 0;                  ///< Excess agreement.
    std::optional<double> normalized; ///< Relative gain.
};

/// Frozen mode and purity of an occupied phase.
struct Phase
{
    std::uint64_t value = 0; ///< Modal observation.
    std::uint64_t hits = 0;  ///< Modal frequency.
    std::uint64_t known = 0; ///< Observed cases.
};

/// A predicted assignment, positive event or discrepancy.
struct PeriodicExample
{
    ByteRange record{};                     ///< Absolute raw range.
    ByteRange field{};                      ///< Selector span.
    std::uint64_t ordinal = 0;              ///< Original record order.
    std::uint64_t phase = 0;                ///< Slot index or epoch.
    std::optional<std::uint64_t> timestamp; ///< Capture time.
    std::optional<std::uint64_t> expected;  ///< Predicted value.
    std::optional<std::uint64_t> actual;    ///< Actual value.
    bool validation = false;                ///< Primary hold-out.
    std::string reason;                     ///< Outcome.
    std::array<ByteRange, 3> inputs{};      ///< All selector spans.
};

/// Event matching is one-to-one, even at duplicate timestamps.
struct Events
{
    std::uint64_t observed = 0;    ///< Known events.
    std::uint64_t slots = 0;       ///< Predicted slots.
    std::uint64_t matched = 0;     ///< Occupied slots.
    std::uint64_t missed = 0;      ///< Unoccupied slots.
    std::uint64_t extras = 0;      ///< Out-of-slot events.
    std::uint64_t duplicates = 0;  ///< Reused slots.
    std::uint64_t warmup = 0;      ///< Excluded phase seeds.
    double precision = 0;          ///< Hits per event.
    double recall = 0;             ///< Hits per slot.
    double f1 = 0;                 ///< Harmonic mean.
    std::optional<double> median;  ///< Absolute jitter in ns.
    std::optional<double> p95;     ///< Upper jitter in ns.
    std::optional<double> maximum; ///< Largest residual.
    std::optional<double> drift;   ///< Residual slope in ppm.
};

/// Comparable observations and competing controls for one frozen rule.
struct Metrics
{
    std::uint64_t records = 0;     ///< Population.
    std::uint64_t segments = 0;    ///< Continuous runs.
    std::uint64_t cycles = 0;      ///< Complete cycles.
    std::uint64_t known = 0;       ///< Observed values.
    std::uint64_t matched = 0;     ///< Correct predictions.
    std::uint64_t comparable = 0;  ///< Eligible predictions.
    std::uint64_t resets = 0;      ///< Sequence restarts.
    std::uint64_t missing = 0;     ///< No usable value.
    std::uint64_t inactive = 0;    ///< Known false guard.
    std::uint64_t consecutive = 0; ///< Adjacent known pairs.
    std::uint64_t unchanged = 0;   ///< Equal neighbors.
    double phaseCoverage = 0;      ///< Observed phase share.
    double stability = 0;          ///< Passing cycle share.
    double constant = 0;           ///< Pooled majority.
    double gain = 0;               ///< Over marginal hits.
    double independentGain = 0;    ///< Over best alternative.
    Lag lag;                       ///< Matched endpoints.
    Events events;                 ///< Occurrence accuracy.
};

/// The selector and its period are immutable after the discovery prefix.
struct PeriodicRule
{
    Axis axis = Axis::RecordOrdinal;         ///< Period units.
    Kind kind = Kind::ValueCycle;            ///< Prediction class.
    type::TypeRule selector;                 ///< Exact expression.
    std::optional<std::uint64_t> identifier; ///< Individual event.
    std::uint64_t period = 0;                ///< Smallest usable period.
    std::vector<Phase> phases;               ///< Discovery slot modes.
    std::vector<std::byte> marker;           ///< Raw marker.
    std::uint64_t phase = 0;                 ///< First offset or time.
    std::uint64_t tolerance = 0;             ///< Time tolerance in ns.
    std::uint64_t resolution = 0;            ///< Observed clock quantum.
    std::uint32_t source = 0;                ///< Optional source lane.
    std::uint32_t direction = 0;             ///< Optional direction.
    std::int64_t step = 0;                   ///< Modular increment.
    std::uint64_t modulus = 0;               ///< Wrap basis.
    std::uint32_t stride = 1;                ///< Interleaved distance.
    std::size_t bit = 0;                     ///< Upstream rule bit.
};

/// Competition, reduction and validation for a single prediction.
struct PeriodicHypothesis
{
    std::size_t scopeTrial = 0;            ///< Scope-local reference.
    std::size_t id = 0;                    ///< Report-local ID.
    std::size_t scopeId = 0;               ///< Zero for raw bytes.
    std::vector<std::size_t> ruleIds;      ///< Framing prerequisites.
    PeriodicRule rule;                     ///< Frozen hypothesis.
    Metrics discovery;                     ///< Primary training.
    Metrics confirmation;                  ///< Confirmation suffix.
    Metrics validation;                    ///< Untouched hold-out.
    std::vector<CaptureCheck> external;    ///< Independent captures.
    std::vector<Lag> alternatives;         ///< Competing periods.
    std::vector<std::uint64_t> harmonics;  ///< Redundant multiples.
    std::vector<std::uint64_t> subperiods; ///< Component schedules.
    std::vector<PeriodicExample> examples; ///< Positive predictions.
    std::vector<PeriodicExample> failures; ///< Deviations.
    type::PermutationTest permutation;     ///< Block controls.
    std::vector<std::string> reasons;      ///< Competing roles.
    std::string sourceLabel;               ///< Sender lane label.
    std::string directionLabel;            ///< Direction lane label.
    std::string role = "UNRESOLVED";       ///< Interpretive role.
    std::string conclusion;                ///< Per-rule outcome.
    double purity = 0;                     ///< Modal phase agreement.
    double entropy = 0;                    ///< Value entropy.
    double conditionalEntropy = 0;         ///< Entropy given phase.
    std::optional<double> explained;       ///< Normalized information.
    double sourceControl = 0;              ///< Sender agreement.
    double lengthControl = 0;              ///< Size agreement.
    Support periodicity = Support::Weak;   ///< Uncapped cycle.
    Support identifier = Support::Weak;    ///< Independent role.
    Support support = Support::Weak;       ///< Framing-capped.
    bool confirmed = false;                ///< Discovery confirmation.
};

/// Raw markers and field schedules have independent scope conclusions.
using PeriodicReport = SignalReport<PeriodicHypothesis>;
} // namespace protolens::analysis::message::periodic
