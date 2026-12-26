// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Hold exact, independently reducible counters for inspection.
 */
export module protolens.analysis.message.boundary.statistics;

import std;
import protolens.analysis.message.boundary.rule;

export namespace protolens::analysis::message::boundary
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

private:
    /**
     * @brief Combine frequency bins of equal size.
     * @param[in,out] into Exclusive destination.
     * @param from Read-only contribution.
     */
    static void Add(std::span<std::uint64_t> into, std::span<const std::uint64_t> from);
};
} // namespace protolens::analysis::message::boundary
