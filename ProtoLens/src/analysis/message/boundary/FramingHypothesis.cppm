// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Represent equivalent cuts and the evidence for each explanation.
 */
export module protolens.analysis.message.boundary.hypothesis;

import std;
export import protolens.analysis.message.boundary.fixed.period;

export namespace protolens::analysis::message::boundary
{
/// Strength of one proposed interpretation on this input.
enum class Support
{
    Strong,    ///< Repeated confirmation.
    Supported, ///< Corroborating data.
    Weak       ///< Ambiguous or too short.
};

/// Outcome of inspecting one predicted record start.
enum class RecordStatus
{
    Complete,      ///< Fits the file.
    NeedMoreData,  ///< Field crosses a block.
    Truncated,     ///< Incomplete at EOF.
    InvalidLength, ///< No forward progress.
    Overflow,      ///< Arithmetic overflow.
    LimitExceeded  ///< Beyond search budget.
};

/// An aligned column tested against unrelated byte positions.
struct ColumnEvidence
{
    std::uint32_t offset;       ///< Relative to a start.
    std::uint64_t observations; ///< Records with this byte.
    std::uint32_t distinct;     ///< Different byte values.
    double entropy;             ///< Bits per byte.
    double equalityRate;        ///< Matching pairs.
    double backgroundRate;      ///< Baseline match rate.
};

/// Observations specific to a length prediction.
struct LengthEvidence
{
    std::uint32_t votes = 0;                    ///< Marker gap support.
    std::uint64_t validationStart = 0;          ///< End of training.
    std::uint64_t validation = 0;               ///< Held-out records.
    std::uint64_t matches = 0;                  ///< Confirmed predictions.
    std::uint64_t controls = 0;                 ///< Offset control matches.
    std::optional<std::uint32_t> markerOffset;  ///< Frozen feature.
    std::optional<std::uint8_t> markerByte;     ///< Predicted value.
    std::uint64_t validationChanges = 0;        ///< Held-out size changes.
    std::uint64_t trials = 0;                   ///< Eligible predictions.
    std::uint64_t controlTrials = 0;            ///< Shifted probes.
    RecordStatus stop = RecordStatus::Complete; ///< Final step.
    std::uint64_t stopOffset = 0;               ///< First unparsed byte.
    std::vector<ColumnEvidence> columns;        ///< Non-field statistics.
};

/// One rule and its own evidence for a common sequence of boundaries.
struct RuleObservation
{
    /**
     * @brief Associate an alignment with a fixed period.
     * @param fixed Constant record size.
     * @param level Evidence for this alignment.
     * @param basis Position of the invariant run.
     */
    RuleObservation(FixedLengthRule fixed, Support level, LayoutBasis basis)
        : rule{fixed}, support{level}, detail{basis}
    {
    }

    /**
     * @brief Retain the verification for this particular field.
     * @param field Decoded length formula.
     * @param level Evidence for this predictor.
     * @param evidence Observations transferred to the report.
     */
    RuleObservation(LengthFieldRule field, Support level, LengthEvidence evidence)
        : rule{field}, support{level}, detail{std::move(evidence)}
    {
    }

    FramingRule rule; ///< Size calculation.
    Support support;  ///< Evidence level.
    /// Fixed alignment assumption or length verification details.
    std::variant<LayoutBasis, LengthEvidence> detail;
};

/// A preview is bounded independently of the original record size.
struct RecordObservation
{
    ByteRange range;     ///< Entire record.
    std::string preview; ///< First 32 bytes at most.
};

/// Only complete, consecutive records contribute to these counts.
struct LengthStatistics
{
    std::uint64_t minimum = 0;  ///< Shortest record.
    std::uint64_t maximum = 0;  ///< Longest record.
    std::uint64_t total = 0;    ///< Covered bytes.
    std::uint64_t count = 0;    ///< Complete records.
    std::uint32_t distinct = 0; ///< Unique lengths, capped.
    bool capped = false;        ///< Count is a lower bound.
};

/// One continuous interpretation of a file interval.
struct FramingRegion
{
    ByteRange range;                        ///< Scope of the search.
    ByteRange prefix;                       ///< Unexplained beginning.
    ByteRange suffix;                       ///< Unexplained ending.
    LengthStatistics lengths;               ///< Summary for all cuts.
    std::vector<RecordObservation> records; ///< Bounded preview.
};

/// All members give the same complete records throughout the region.
struct FramingHypothesis
{
    FramingRegion region;               ///< Common boundaries.
    std::vector<RuleObservation> rules; ///< Alternative rules.
    /// A discriminating probe, when one is known.
    std::optional<std::uint64_t> probeValue;
    /// Relative field position shared by competing encodings.
    std::optional<std::uint32_t> ambiguousOffset;
};

/// The first inconsistent position for a discarded rule.
struct Counterexample
{
    LengthFieldRule rule; ///< Failed interpretation.
    std::uint64_t start;  ///< Initial prediction.
    std::uint64_t offset; ///< Broken prediction.
    RecordStatus reason;  ///< Cause of rejection.
};

/// First unequal next offsets for two chains with a shared prefix.
struct Divergence
{
    std::uint64_t start;    ///< Shared record start.
    std::uint64_t left;     ///< First prediction.
    std::uint64_t right;    ///< Other prediction.
    LengthFieldRule first;  ///< First explanation.
    LengthFieldRule second; ///< Other explanation.
};

/// Repeated byte keys observed in the discovery prefix.
struct MarkerObservation
{
    std::string hex;                    ///< Bytes in wire order.
    std::uint32_t count;                ///< Occurrences in sample.
    std::vector<std::uint32_t> offsets; ///< First positions.
};

/// Discovery budgets and observations, separate from accepted cuts.
struct LengthDiscovery
{
    BoundaryStatus status = BoundaryStatus::InsufficientData; ///< Outcome.
    std::uint64_t sampleBytes = 0;                            ///< Prefix for nomination.
    std::uint64_t tested = 0;                                 ///< Direct combinations.
    std::uint64_t anchored = 0;                               ///< Marker nominations.
    std::uint64_t shortlisted = 0;                            ///< Short-chain survivors.
    std::uint64_t sampled = 0;                                ///< Sample finalists.
    std::uint64_t verified = 0;                               ///< Full stream trials.
    std::uint64_t rejected = 0;                               ///< Failed full trials.
    std::uint64_t markerCount = 0;                            ///< Repeated anchors.
    std::vector<Divergence> divergences;                      ///< Disputed boundaries.
    bool truncated = false;                                   ///< A budget was reached.
    std::vector<MarkerObservation> markers;                   ///< Bounded key samples.
    std::vector<std::string> limits;                          ///< Hit search limits.
    /// First failures in stable nomination order.
    std::vector<Counterexample> counterexamples;
};
} // namespace protolens::analysis::message::boundary
