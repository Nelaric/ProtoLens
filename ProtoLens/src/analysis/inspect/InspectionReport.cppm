// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Own the evidence for fixed-length records in a raw byte stream.
 */
export module protolens.analysis.inspect.report;

import std;
export import protolens.core.result;

export namespace protolens::analysis::inspect
{
/// Zero-based file offsets. The end is exclusive.
struct ByteRange
{
    std::uint64_t begin; ///< First byte.
    std::uint64_t end;   ///< One past the last.

    /**
     * @brief Measure this ordered range.
     * @return Number of bytes.
     */
    [[nodiscard]] std::uint64_t Size() const noexcept
    {
        return end - begin;
    }
};

/// Outcome of a completed search, including streams with no evidence.
enum class InspectionStatus
{
    InsufficientData, ///< Fewer than six bytes.
    NoSignal,         ///< Single byte value.
    NoCandidate,      ///< No interval passed.
    LocalOnly,        ///< Only local evidence.
    Candidates        ///< Has a global period.
};

/// Strength and extent of support for one candidate.
enum class PeriodEvidence
{
    Distributed, ///< At least 75% support.
    ShortSample, ///< Global evidence only.
    Local,       ///< Some intervals pass.
    Rejected     ///< No supported region.
};

/// Counts and rates for pairs wholly contained in a region.
struct RegionScore
{
    ByteRange range;           ///< Source interval.
    std::uint64_t matches;     ///< Equal byte pairs.
    std::uint64_t comparisons; ///< Eligible pairs.
    double equalityRate;       ///< Observed fraction.
    double backgroundRate;     ///< Independent draws.
    double gain;               ///< Excess fraction.
    bool supported;            ///< Passes both cutoffs.
};

/// Observations for a cyclic run of invariant byte positions.
struct FixedRun
{
    std::uint32_t phase;  ///< Absolute offset modulo L.
    std::uint32_t length; ///< Run length in bytes.
    std::string hex;      ///< Fixed bytes in order.
    std::uint64_t count;  ///< Complete occurrences.
    /// Up to eight absolute offsets within the region.
    std::vector<std::uint64_t> offsets;
};

/// Interpretation of the fixed run used to align records.
enum class LayoutBasis
{
    FixedPrefix, ///< Starts a record.
    FixedSuffix  ///< Ends a record.
};

/// A possible slicing, with offsets into the original file.
struct RecordLayout
{
    LayoutBasis basis;         ///< Alignment assumption.
    std::uint64_t start;       ///< First complete record.
    std::uint64_t recordCount; ///< Complete records.
    ByteRange prefix;          ///< Leading remainder.
    ByteRange suffix;          ///< Trailing remainder.
    /// Hexadecimal previews, at most 32 bytes per record.
    std::vector<std::string> preview;
};

/// A region may support a period without suggesting an alignment.
struct RegionLayouts
{
    ByteRange range;                   ///< Scored file interval.
    std::vector<FixedRun> fixedRuns;   ///< Longest first.
    std::vector<RecordLayout> layouts; ///< Proposed cuts.
};

/// Evidence for one tested length, including rejected candidates.
struct PeriodResult
{
    std::uint32_t period;               ///< Distance in bytes.
    std::array<std::uint64_t, 3> votes; ///< Widths 1, 2 and 4.
    PeriodEvidence evidence;            ///< Spatial support.
    RegionScore global;                 ///< Whole-stream score.
    std::vector<RegionScore> segments;  ///< Contiguous intervals.
    /// Equality rates at adjacent legal distances, lower then higher.
    std::array<std::optional<double>, 2> neighborRates;
    /// Shortest accepted proper divisor, if present.
    std::optional<std::uint32_t> multipleOf;
    /// Global hypotheses or just the supported local intervals.
    std::vector<RegionLayouts> regions;
};

/// Self-contained inspection output, independent of the input lifetime.
struct InspectionReport
{
    std::filesystem::path name;        ///< Input basename.
    std::uint64_t sizeBytes;           ///< Stream length.
    std::uint32_t maxPeriod;           ///< Requested limit.
    std::uint32_t effectiveMax;        ///< Sample-limited bound.
    bool exhaustive = false;           ///< Every length tested.
    bool truncated = false;            ///< Nominees were dropped.
    InspectionStatus status;           ///< Search outcome.
    std::vector<PeriodResult> periods; ///< Ranked observations.
};

/// Failure before a complete inspection report could be produced.
enum class InspectionFailure : std::uint32_t
{
    InvalidPeriod, ///< Limit outside bounds.
    Open,          ///< Unreadable input.
    Read,          ///< Incomplete file read.
    Changed        ///< Metadata changed.
};
} // namespace protolens::analysis::inspect

export namespace protolens
{
/// Store the failure reason independently of the input stream.
template <> struct ErrorTraits<analysis::inspect::InspectionFailure>
{
    /// Domain-local code for an inspection failure.
    static constexpr ErrorId Id{ErrorDomain::Inspect, 1};

    /**
     * @brief Encode the failure reason in the first word.
     * @param reason Failed operation.
     * @return Owned context.
     */
    static constexpr Error::Context Encode(analysis::inspect::InspectionFailure reason) noexcept
    {
        return {std::to_underlying(reason), 0, 0};
    }

    /**
     * @brief Recover the failed operation.
     * @param words Context from Encode.
     * @return Original failure reason.
     */
    static constexpr analysis::inspect::InspectionFailure Decode(const Error::Context& words) noexcept
    {
        return static_cast<analysis::inspect::InspectionFailure>(words[0]);
    }
};
} // namespace protolens
