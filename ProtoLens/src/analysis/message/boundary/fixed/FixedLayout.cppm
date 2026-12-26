// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Partition the stream for period scoring.
 */
export module protolens.analysis.message.boundary.fixed.layout;

import std;
import protolens.analysis.message.boundary.rule;
export import protolens.analysis.message.boundary.layout;

export namespace protolens::analysis::message::boundary
{
/// Add a bounded left lookback and period-specific segments.
class FixedLayout final : public ScanLayout
{
public:
    /**
     * @brief Generate the common subdivision of all segment boundaries.
     * @param size Number of bytes in a nonempty stream.
     * @param limit Effective search bound between 2 and 65536.
     * @param blockSize Positive core length, adjustable in tests.
     * @validation Require positive block size and a legal limit.
     */
    FixedLayout(std::uint64_t size, std::uint32_t limit, std::uint32_t blockSize = 4 * 1024 * 1024);

    /**
     * @brief Partition the whole file for a candidate distance.
     * @param period Candidate period in bytes.
     * @pre The period lies in the search range.
     * @return Two to eight segments, or none for a short sample.
     */
    [[nodiscard]] std::vector<ByteRange> Segments(std::uint32_t period) const;

    /// Largest distance with enough data to compare.
    const std::uint32_t maxPeriod;
    /// Disjoint frequency bins for every possible segment count.
    const std::vector<ByteRange> intervals;

private:
    /**
     * @brief Compute an interior division without overflow.
     * @param size Input extent.
     * @param index Cut number within the subdivision.
     * @param count Positive number of segments.
     * @return Absolute byte position.
     */
    static std::uint64_t Boundary(std::uint64_t size, std::uint64_t index, std::uint64_t count);

    /**
     * @brief Partition the input at all possible segment boundaries.
     * @param size Whole input size.
     * @return Nonempty elementary ranges in order.
     */
    static std::vector<ByteRange> Subdivide(std::uint64_t size);
};
} // namespace protolens::analysis::message::boundary
