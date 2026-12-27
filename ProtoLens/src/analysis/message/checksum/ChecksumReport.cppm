// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Describe checksum constraints separately from storage evidence.
 */
export module protolens.analysis.message.checksum.report;

import std;
export import protolens.analysis.message.checksum.algorithms;
export import protolens.analysis.message.validation;
export import protolens.analysis.message.record;

export namespace protolens::analysis::message::checksum
{
/// Coordinate system in which offsets and byte order are interpreted.
enum class Domain
{
    Wire,      ///< Original file bytes.
    LayerWire, ///< After parent decoding.
    Logical    ///< After local decoding.
};

/// Storage conventions are independent of CRC reflection.
enum class Storage
{
    Big,     ///< Most significant first.
    Little,  ///< Least significant first.
    AsciiHex ///< Two digits per octet.
};

/// All positions denote boundaries between bytes.
enum class Base
{
    RecordStart,   ///< Before the first byte.
    FieldStart,    ///< Length prefix.
    FieldEnd,      ///< Actual encoded end.
    PayloadStart,  ///< Header end.
    PayloadEnd,    ///< Before a trailer.
    TrailerStart,  ///< Known trailer.
    RecordEnd,     ///< Exclusive end.
    ChecksumStart, ///< Before the check.
    ChecksumEnd    ///< After the check.
};

/// A signed, bounded adjustment to a per-record anchor.
struct Position
{
    Base base{};    ///< Anchor in this domain.
    int offset = 0; ///< Signed displacement.

    /// Compare exact expressions.
    auto operator<=>(const Position&) const = default;
};

/// An ordered half-open input interval.
struct Interval
{
    Position begin; ///< Inclusive.
    Position end;   ///< Exclusive.

    /// Compare both anchor choices.
    auto operator<=>(const Interval&) const = default;
};

/// Treatment applies to storage bytes included in an interval.
enum class Treatment
{
    Exclude,       ///< Omit stored bytes.
    ZeroFill,      ///< Feed zeros instead.
    IncludeResidue ///< Check a named residue.
};

/// Discovery can freeze a single independent applicability test.
enum class Test
{
    Always,      ///< All complete rows.
    Equal,       ///< Exact guard.
    NotEqual,    ///< Other branch.
    MaskSet,     ///< All mask bits set.
    MaskClear,   ///< All bits clear.
    LengthRange, ///< Logical length.
    FieldPresent ///< Readable position.
};

/// Only a known independent guard may deactivate a rule.
struct Condition
{
    Test test = Test::Always; ///< Predicate.
    Field guard;              ///< Logical octets.
    std::uint64_t value = 0;  ///< Literal or minimum.
    std::uint64_t upper = 0;  ///< Inclusive maximum.

    /// Compare complete guards.
    auto operator<=>(const Condition&) const = default;
};

/// A frozen prediction, including its framing prerequisite.
struct ChecksumRule
{
    std::size_t profile = 0;                  ///< Catalogue index.
    std::size_t bit = 0;                      ///< Local framing bit.
    Storage storage = Storage::Big;           ///< Output representation.
    Domain domain = Domain::Wire;             ///< Processing domain.
    Position location{Base::RecordEnd, -1};   ///< First storage byte.
    Interval coverage{{}, {Base::RecordEnd}}; ///< First input range.
    std::optional<Interval> second;           ///< Optional disjoint range.
    Treatment treatment = Treatment::Exclude; ///< Storage handling.
    Condition condition;                      ///< Applicability guard.

    /**
     * @brief Query the byte count of the stored representation.
     * @return Binary width or twice that for hexadecimal digits.
     */
    [[nodiscard]] unsigned Width() const noexcept
    {
        return Profiles()[profile].width * (storage == Storage::AsciiHex ? 2 : 1);
    }

    /// Compare the complete model including the condition.
    auto operator<=>(const ChecksumRule&) const = default;
};

/// A concrete recomputation in original file coordinates.
struct ChecksumExample
{
    ByteRange record{};                   ///< Complete record.
    ByteRange storage{};                  ///< Encoded output span.
    std::vector<ByteRange> coverage;      ///< Ordered wire fragments.
    std::uint32_t observed = 0;           ///< Stored integer.
    std::uint32_t expected = 0;           ///< Recomputed value.
    std::optional<std::uint32_t> residue; ///< Raw CRC or sum.
    bool validation = false;              ///< Primary hold-out.
    std::string reason;                   ///< Comparison outcome.
};

/// Repetitions do not increase the amount of independent evidence.
struct Counts
{
    std::uint64_t records = 0;         ///< Complete rows.
    std::uint64_t applicable = 0;      ///< Active rule.
    std::uint64_t notApplicable = 0;   ///< Known false guard.
    std::uint64_t missing = 0;         ///< Absent storage.
    std::uint64_t unknown = 0;         ///< Unknown symbol or guard.
    std::uint64_t comparable = 0;      ///< Known input and output.
    std::uint64_t matched = 0;         ///< Exact matches.
    std::uint64_t distinct = 0;        ///< Different inputs.
    std::uint64_t distinctOutputs = 0; ///< Different predictions.
    std::uint64_t novel = 0;           ///< First seen in this set.
    std::uint64_t novelMatched = 0;    ///< Correct novel inputs.
    std::uint64_t conflicts = 0;       ///< Same input, new output.
    bool limited = false;              ///< Diversity lower bounds.
};

/// Competing explanations retained after testing distinguishing rows.
struct Alternative
{
    ChecksumRule rule;              ///< Frozen alternative.
    std::string reason;             ///< Source of ambiguity.
    std::uint64_t differences = 0;  ///< Different predictions.
    std::uint64_t failures = 0;     ///< Failed checks.
    std::optional<ByteRange> first; ///< Distinguishing record.
};

/// Simpler explanations use one input site, record size or order.
struct Rival
{
    std::string basis;           ///< Input or metadata.
    int offset = 0;              ///< Negative from input end.
    std::string operation;       ///< Modular operation.
    std::uint32_t constant = 0;  ///< Fitted literal.
    std::uint64_t confirmed = 0; ///< Correct discovery checks.
    std::uint64_t compared = 0;  ///< Hold-out tests.
    std::uint64_t matched = 0;   ///< Hold-out matches.
};

/// A checksum constraint can survive without a unique output position.
struct ChecksumHypothesis
{
    std::size_t scopeTrial = 0;       ///< Scope-local reference.
    std::size_t id = 0;               ///< Report-local ID.
    std::size_t scopeId = 0;          ///< Logical interpretation.
    std::vector<std::size_t> ruleIds; ///< Upstream rule IDs.
    ChecksumRule rule;                ///< Representative formula.
    Counts discovery;                 ///< All sampled primary rows.
    Counts confirmation;              ///< Discovery suffix.
    Counts validation;                ///< Untouched hold-out.
    /// Sorted discovery input fingerprints for conservative novelty checks.
    std::vector<std::uint64_t> knownInputs;
    std::vector<CaptureCheck> external;     ///< Independent captures.
    std::vector<ChecksumExample> examples;  ///< Successful checks.
    std::vector<ChecksumExample> failures;  ///< Contradictions.
    std::vector<std::size_t> coveredChecks; ///< Included output IDs.
    std::vector<Rival> controls;            ///< Surviving simple rules.
    std::optional<double> independentGain;  ///< Over best competitor.
    std::vector<int> copyDisplacements;     ///< Equal output offsets.
    std::vector<Alternative> alternatives;  ///< Competing formulas.
    std::vector<std::string> reasons;       ///< Decision rationale.
    type::PermutationTest permutation;      ///< Unique input controls.
    std::optional<double> background;       ///< Empirical coincidence.
    double randomRate = 0;                  ///< Uniform output reference.
    std::size_t varyingInputs = 0;          ///< Independent input sites.
    std::string match;                      ///< Match quality.
    std::string conclusion;                 ///< Per-constraint outcome.
    Support constraint = Support::Weak;     ///< Recomputability.
    Support algorithm = Support::Weak;      ///< Algorithm identity.
    Support coverage = Support::Weak;       ///< Range identity.
    Support storage = Support::Weak;        ///< Physical location.
    Support support = Support::Weak;        ///< Capped by framing.
    bool locationAmbiguous = false;         ///< Exchangeable outputs.
    bool coverageAmbiguous = false;         ///< Equal observed ranges.
    bool algorithmAmbiguous = false;        ///< Equivalent profiles.
    bool confirmed = false;                 ///< Frozen before hold-out.
};

/// All checksum constraints and their scope-specific alternatives.
using ChecksumReport = SignalReport<ChecksumHypothesis>;
} // namespace protolens::analysis::message::checksum
