// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Hold exact, independently reducible counters for inspection.
 */
export module protolens.analysis.inspect.statistics;

import std;
import protolens.analysis.inspect.report;

export namespace protolens::analysis::inspect
{
/// Counts are combined before floating-point probabilities are formed.
using ByteCounts = std::array<std::uint64_t, 256>;

/// One frequency table per elementary interval of ScanLayout.
struct FrequencyStats
{
    /// In ascending order of file offsets.
    std::vector<ByteCounts> intervals;

    /**
     * @brief Sum corresponding byte counts.
     * @param other Disjoint contribution with the same layout.
     */
    void Merge(const FrequencyStats& other);

    /**
     * @brief Test for a single value without rounding probabilities.
     * @return True if all observations across all bins are identical.
     */
    [[nodiscard]] bool IsConstant() const;

    /**
     * @brief Compute the collision probability for a union of intervals.
     * @param bins Elementary ranges used when accumulating counts.
     * @param region Nonempty range with both ends on bin boundaries.
     * @return Sum of squared frequencies of individual byte values.
     */
    [[nodiscard]] double Background(std::span<const ByteRange> bins, ByteRange region) const;
};

/// Nearest prior occurrence distances for a single fragment width.
struct GapHistogram
{
    std::uint32_t width;              ///< Fragment byte count.
    std::vector<std::uint64_t> votes; ///< Indexed by distance.

    /**
     * @brief Accumulate votes for the same width and search limit.
     * @param other Votes owned by other input blocks.
     */
    void Merge(const GapHistogram& other);
};

/// One comparison interval with an optional changed-phase bitset.
struct RegionStats
{
    std::uint64_t matches = 0;               ///< Equal byte pairs.
    std::uint64_t comparisons = 0;           ///< All eligible pairs.
    std::vector<std::uint64_t> mismatchMask; ///< Set on any mismatch.

    /**
     * @brief Add pair counts and union mismatch bits.
     * @param other Corresponding interval from disjoint blocks.
     */
    void Merge(const RegionStats& other);
};

/// A candidate needs segment and alignment data, a neighbor only totals.
struct DistanceStats
{
    RegionStats global;                ///< Across all blocks.
    std::vector<RegionStats> segments; ///< Within segment bounds.
};

/// Counts owned by one slot and one batch of distinct distances.
struct BatchStats
{
    /// Position in the associated batch identifies each distance.
    std::vector<DistanceStats> distances;

    /**
     * @brief Merge another slot's partial results.
     * @param other Same batch with identically sized bitsets.
     */
    void Merge(const BatchStats& other);
};
} // namespace protolens::analysis::inspect
