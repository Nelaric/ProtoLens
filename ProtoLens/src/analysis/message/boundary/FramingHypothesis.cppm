// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Represent equivalent cuts and the evidence for each explanation.
 */
export module protolens.analysis.message.boundary.hypothesis;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.message.boundary.length.decoder;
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

/// Independent tests on frozen features outside structural bytes.
struct ValidationEvidence
{
    std::uint32_t votes = 0;                    ///< Marker gap support.
    std::uint64_t validationStart = 0;          ///< End of training.
    std::uint64_t validation = 0;               ///< Held-out records.
    std::uint64_t matches = 0;                  ///< Confirmed predictions.
    std::uint64_t controls = 0;                 ///< Offset control matches.
    std::optional<std::uint32_t> markerOffset;  ///< Frozen feature.
    std::optional<std::uint8_t> markerByte;     ///< Predicted value.
    bool highOctet = false;                     ///< Value at least 128.
    std::uint64_t wideValidation = 0;           ///< Held-out wide fields.
    std::uint64_t validationChanges = 0;        ///< Held-out size changes.
    std::uint64_t trials = 0;                   ///< Eligible predictions.
    std::uint64_t controlTrials = 0;            ///< Shifted probes.
    RecordStatus stop = RecordStatus::Complete; ///< Final step.
    std::uint64_t stopOffset = 0;               ///< First unparsed byte.
    std::vector<ColumnEvidence> columns;        ///< Non-field statistics.
};

/// A constant period and the phase that suggested this alignment.
struct FixedObservation
{
    FixedLengthRule rule; ///< Period.
    LayoutBasis basis;    ///< Alignment assumption.
};

/// Checked predictions for a fixed-width field.
struct LengthObservation
{
    LengthFieldRule rule;          ///< Linear formula.
    ValidationEvidence validation; ///< Independent trials.
};

/// Actual integer widths, including those first seen after training.
using WidthCounts = std::array<std::uint64_t, 5>;

/// Checked predictions for a canonical ULEB128 field.
struct VarIntObservation
{
    VarIntRule rule;               ///< Dynamic formula.
    ValidationEvidence validation; ///< Independent trials.
    WidthCounts widths;            ///< Count by width minus one.
};

/// Terminators are consumed, even when there is no preceding payload.
struct DelimiterObservation
{
    DelimiterRule rule;            ///< Closing sequence.
    ValidationEvidence validation; ///< Independent trials.
    std::uint64_t empty;           ///< Empty payloads.
};

/// An opening, closing or paired explanation of these cuts.
struct MarkerObservation
{
    MarkerRule rule;               ///< Required markers.
    ValidationEvidence validation; ///< Independent trials.
    std::uint64_t conflicts;       ///< Extra internal heads.
    std::uint64_t unmatched;       ///< Unpaired markers.
};

/// Difference between a logical record and the bytes it consumed.
struct EscapeStatistics
{
    std::uint64_t overhead = 0;     ///< Extra raw bytes.
    std::uint64_t changed = 0;      ///< Records with escapes.
    std::uint64_t unchanged = 0;    ///< Without escapes.
    std::uint64_t rawMatches = 0;   ///< Uncorrected hits.
    std::uint64_t corrected = 0;    ///< Corrected hits.
    std::uint64_t improvements = 0; ///< New held-out hits.
    std::uint64_t variations = 0;   ///< Held-out cost changes.
    /// Logical sizes for the first preview records.
    std::vector<std::uint64_t> logicalLengths;
};

/// A payload transformation and its measured effect on predictions.
struct EscapedLengthObservation
{
    EscapedLengthRule rule;        ///< Full wire formula.
    ValidationEvidence validation; ///< Independent trials.
    WidthCounts widths;            ///< Base field widths.
    EscapeStatistics escapes;      ///< Correction evidence.
};

/// The rule and evidence form one typed alternative.
struct RuleObservation
{
    Support support; ///< Strength on this input.
    /// Each alternative owns its parameters and their observations.
    std::variant<FixedObservation, LengthObservation, DelimiterObservation, MarkerObservation, VarIntObservation,
                 EscapedLengthObservation>
        detail;

    /**
     * @brief Extract the observed parameters for comparison or replay.
     * @return A copy including any substitution codes.
     */
    [[nodiscard]] FramingRule Rule() const;

    /**
     * @brief Access the independent predictions of a variable rule.
     * @return Borrowed evidence while this value lives, or null for fixed.
     */
    [[nodiscard]] const ValidationEvidence* Validation() const noexcept;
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
    ByteRange range;          ///< Scope of the search.
    ByteRange prefix;         ///< Unexplained beginning.
    ByteRange suffix;         ///< Unexplained ending.
    LengthStatistics lengths; ///< Summary for all cuts.
    /// Raw parent spans sampled independently of display previews.
    std::vector<ByteRange> samples;
    std::vector<RecordObservation> records; ///< Bounded preview.
};

/// Different explanations that the current observations cannot separate.
enum class AmbiguityKind
{
    FieldWidth,      ///< Fixed byte width.
    IntegerEncoding, ///< Fixed or variable.
    LengthOrigin,    ///< Counting origin.
    DelimiterWidth,  ///< Terminator extent.
    MarkerRole,      ///< Tail or separator.
    MarkerCollision, ///< Internal match.
    EscapeOverhead,  ///< Extra wire bytes.
    EscapeMapping,   ///< Unknown byte value.
    FixedOrVariable, ///< Constant or varying.
    PayloadLayout,   ///< Interior bounds.
    NestedStructure  ///< Child partition.
};

/// A question about one or two rules, indexed after sorting.
struct Ambiguity
{
    AmbiguityKind kind;                  ///< Source of uncertainty.
    std::size_t first;                   ///< One-based rule index.
    std::optional<std::size_t> second;   ///< Competing rule index.
    std::optional<std::uint32_t> offset; ///< Relative field offset.
    std::optional<std::uint64_t> probe;  ///< Discriminating value.
    std::vector<std::uint32_t> widths;   ///< Possible byte widths.
};

/// A proposed interior, relative to each complete parent record.
struct PayloadLayout
{
    bool afterField;       ///< Skip actual field first.
    std::uint32_t header;  ///< Extra leading bytes.
    std::uint32_t trailer; ///< Extra trailing bytes.

    /**
     * @brief Locate an interior in the parent's logical coordinates.
     * @param record Complete parent span in the current scope.
     * @param fieldEnd Relative end of the decoded field, if applicable.
     * @return A nonempty contained payload or no legal layout.
     */
    [[nodiscard]] std::optional<ByteRange> Resolve(ByteRange record, std::uint64_t fieldEnd) const noexcept;

    /// Order layout hypotheses deterministically.
    auto operator<=>(const PayloadLayout&) const = default;
};

/// Child intervals in one actual parent, always in file coordinates.
struct NestedExample
{
    ByteRange parent;               ///< Complete parent.
    ByteRange payload;              ///< Analyzed interior.
    std::vector<ByteRange> records; ///< Bounded child preview.
};

/// The same child parser is restarted for every sampled parent.
struct NestedStructure
{
    std::size_t parentRule = 0;            ///< One-based rule index.
    std::uint32_t level = 0;               ///< Depth below the root.
    PayloadLayout layout{};                ///< Parent interpretation.
    FramingRule rule;                      ///< Child prediction.
    std::vector<FramingRule> alternatives; ///< Equivalent child cuts.
    std::uint64_t controls = 0;            ///< Shifted partitions.
    Support support = Support::Weak;       ///< Independent strength.
    std::uint64_t parents = 0;             ///< Analyzed parents.
    std::uint64_t matched = 0;             ///< Exact partitions.
    std::uint64_t validation = 0;          ///< Held-out parents.
    std::uint64_t confirmed = 0;           ///< Held-out partitions.
    std::uint64_t payloadBytes = 0;        ///< Parent payload total.
    LengthStatistics lengths;              ///< Child statistics.
    /// Children per parent and the corresponding parent counts.
    std::map<std::uint32_t, std::uint64_t> counts;
    std::vector<ByteRange> failures;       ///< Unexplained ranges.
    std::vector<NestedExample> examples;   ///< Raw offsets.
    std::vector<NestedStructure> children; ///< Deeper structure.
};

/// All members give the same complete records throughout the region.
struct FramingHypothesis
{
    FramingRegion region;                ///< Common boundaries.
    std::vector<RuleObservation> rules;  ///< Alternative rules.
    std::vector<Ambiguity> ambiguities;  ///< Unresolved questions.
    std::vector<NestedStructure> nested; ///< Child interpretations.

    /**
     * @brief Access the first rule after deterministic ranking.
     * @pre At least one rule is present.
     * @return Highest-ranked explanation borrowed from this group.
     */
    [[nodiscard]] const RuleObservation& BestRule() const
    {
        return rules.front();
    }

    /**
     * @brief Compute raw coverage once regardless of rule count.
     * @param size Size of the original stream.
     * @return Fraction of bytes covered, zero on an empty stream.
     */
    [[nodiscard]] double Coverage(std::uint64_t size) const noexcept
    {
        return size ? static_cast<double>(region.lengths.total) / size : 0.0;
    }
};

/// The first inconsistent position for a discarded rule.
struct Counterexample
{
    FramingRule rule;     ///< Failed interpretation.
    std::uint64_t start;  ///< Initial prediction.
    std::uint64_t offset; ///< Broken prediction.
    RecordStatus reason;  ///< Cause of rejection.
};

/// First unequal next offsets for two chains with a shared prefix.
struct Divergence
{
    std::uint64_t start; ///< Shared record start.
    std::uint64_t left;  ///< First prediction.
    std::uint64_t right; ///< Other prediction.
    FramingRule first;   ///< First explanation.
    FramingRule second;  ///< Other explanation.
};

/// Repeated sequence observed in the discovery prefix.
struct PatternObservation
{
    std::string hex;                    ///< Bytes in wire order.
    std::uint32_t count;                ///< Overlapping occurrences.
    std::vector<std::uint32_t> offsets; ///< First positions.
};

/// Deterministic accounting for one method, including exhausted budgets.
struct SearchSummary
{
    BoundaryStatus status = BoundaryStatus::InsufficientData; ///< Outcome.
    std::uint64_t tested = 0;                                 ///< Direct combinations.
    std::uint64_t anchored = 0;                               ///< Pattern nominations.
    std::uint64_t shortlisted = 0;                            ///< Short-chain survivors.
    std::uint64_t sampled = 0;                                ///< Sample finalists.
    std::uint64_t verified = 0;                               ///< Full stream trials.
    std::uint64_t rejected = 0;                               ///< Failed full trials.
    std::vector<std::string> limits;                          ///< Hit search limits.

    /**
     * @brief Record each budget once, in discovery order.
     * @param name Stable budget identifier, copied on insertion.
     */
    void Limit(std::string_view name);
};
} // namespace protolens::analysis::message::boundary
