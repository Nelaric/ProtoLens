// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Accumulate repeat spacings and byte comparisons.
 */
export module protolens.analysis.message.boundary.fixed.statistics;

import std;
export import protolens.analysis.message.boundary.statistics;

export namespace protolens::analysis::message::boundary
{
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
} // namespace protolens::analysis::message::boundary
