// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Partition an input independently of its statistical regions.
 */
export module protolens.analysis.inspect.layout;

import std;
import protolens.analysis.inspect.report;

export namespace protolens::analysis::inspect
{
/// Only starts in core own votes. The rest supplies boundary context.
struct BlockSpec
{
    ByteRange core; ///< Bytes owned by the task.
    ByteRange read; ///< Core with halo.
};

/// Immutable scan geometry shared by all tasks for one invocation.
class ScanLayout final
{
public:
    /**
     * @brief Generate the common subdivision of all segment boundaries.
     * @param size Number of bytes in a nonempty stream.
     * @param limit Effective search bound between 2 and 65536.
     * @param blockSize Positive core length, adjustable in tests.
     * @validation Require positive block size and a legal limit.
     */
    ScanLayout(std::uint64_t size, std::uint32_t limit, std::uint32_t blockSize = 4 * 1024 * 1024);

    /**
     * @brief Include the possibly short last block.
     * @return Number of logical cores.
     */
    [[nodiscard]] std::uint64_t BlockCount() const noexcept;

    /**
     * @brief Include the left lookback and up to three trailing bytes.
     * @param index Zero-based core number.
     * @pre The index is below BlockCount().
     * @return Clipped core and read ranges.
     */
    [[nodiscard]] BlockSpec Block(std::uint64_t index) const;

    /**
     * @brief Partition the whole file for a candidate distance.
     * @param period Candidate period in bytes.
     * @pre The period lies in the search range.
     * @return Two to eight segments, or none for a short sample.
     */
    [[nodiscard]] std::vector<ByteRange> Segments(std::uint32_t period) const;

    /// Whole-file interval.
    const ByteRange stream;
    /// Largest distance with enough data to compare.
    const std::uint32_t maxPeriod;
    /// Disjoint frequency bins for every possible segment count.
    const std::vector<ByteRange> intervals;

private:
    /// Core length independent of the search limit.
    std::uint32_t blockSize_;
};
} // namespace protolens::analysis::inspect
