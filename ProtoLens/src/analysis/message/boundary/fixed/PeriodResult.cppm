// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Collect period observations before deciding how to cut records.
 */
export module protolens.analysis.message.boundary.fixed.period;

import std;
export import protolens.analysis.message.boundary.rule;

export namespace protolens::analysis::message::boundary
{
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

/// The result of the fixed-distance search alone.
struct FixedDiscovery
{
    std::uint32_t maxPeriod;           ///< Requested limit.
    std::uint32_t effectiveMax;        ///< Sample-limited bound.
    bool exhaustive = false;           ///< Checked every period.
    bool truncated = false;            ///< Dropped nominees.
    BoundaryStatus status;             ///< Fixed search outcome.
    std::vector<PeriodResult> periods; ///< Ranked observations.
};
} // namespace protolens::analysis::message::boundary
