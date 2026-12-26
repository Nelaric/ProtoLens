// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Partition an input independently of its statistical regions.
 */
export module protolens.analysis.message.boundary.layout;

import std;
import protolens.analysis.message.boundary.rule;

export namespace protolens::analysis::message::boundary
{
/// Only starts in core own votes. The rest supplies boundary context.
struct BlockSpec
{
    ByteRange core; ///< Bytes owned by the task.
    ByteRange read; ///< Core with halo.
};

/// Immutable scan geometry shared by all tasks for one invocation.
class ScanLayout
{
public:
    /**
     * @brief Partition the stream with context clipped at the ends.
     * @param size Stream size in bytes.
     * @param blockSize Maximum number of owned bytes per block.
     * @param left Bytes included before each core.
     * @param right Bytes included after each core.
     * @throws std::invalid_argument For zero block size.
     */
    ScanLayout(std::uint64_t size, std::uint32_t blockSize, std::uint32_t left, std::uint32_t right);

    /**
     * @brief Include the possibly short last block.
     * @return Number of logical cores.
     */
    [[nodiscard]] std::uint64_t BlockCount() const noexcept;

    /**
     * @brief Include context on either side of the block.
     * @param index Zero-based core number.
     * @pre The index is below BlockCount().
     * @return Clipped core and read ranges.
     */
    [[nodiscard]] BlockSpec Block(std::uint64_t index) const;

    /// Whole-file interval.
    const ByteRange stream;

private:
    /// Core length independent of the search limit.
    std::uint32_t blockSize_;
    std::uint32_t left_;  ///< Leading context.
    std::uint32_t right_; ///< Trailing context.
};
} // namespace protolens::analysis::message::boundary
