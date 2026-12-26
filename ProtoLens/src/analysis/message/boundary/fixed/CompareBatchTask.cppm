// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Reuse byte pair comparisons for scores and phase changes.
 */
export module protolens.analysis.message.boundary.fixed.compare;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.core.task;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.read_block;
import protolens.analysis.message.boundary.fixed.statistics;

export namespace protolens::analysis::message::boundary
{
/// Every distance is compared once, including shared neighbors.
struct DistanceSpec
{
    std::uint32_t distance;               ///< Byte displacement.
    std::optional<std::size_t> candidate; ///< Index or control.
    std::vector<ByteRange> segments;      ///< Local intervals.
};

/// Related distances that share one pass over a block's cache lines.
using DistanceBatch = std::vector<DistanceSpec>;

/// Accumulate comparisons owned by the right endpoint of each pair.
class CompareBatchTask final : public Task
{
public:
    /**
     * @brief Bind the stable descriptors and storage of one slot.
     * @param input Buffer held until all readers have returned.
     * @param batch Distances from the immutable verification plan.
     * @param[in,out] output Exclusive accumulator sized for this batch.
     */
    CompareBatchTask(const BlockBuffer& input, const DistanceBatch& batch, BatchStats& output);

private:
    /**
     * @brief Compare the pairs owned by one stripe.
     * @param input Source block with left context.
     * @param stripe Right-hand positions to visit.
     * @param spec Distance and segment geometry.
     * @param[in,out] stats Exclusive batch counters.
     */
    static void CompareStripe(const BlockBuffer& input, ByteRange stripe, const DistanceSpec& spec,
                              DistanceStats& stats);

    /**
     * @brief Accumulate equal pairs and phase mismatches.
     * @param input Buffered input with preceding bytes.
     * @param range Right-hand positions inside the core.
     * @param distance Lag in bytes.
     * @param[in,out] global All-pairs counts.
     * @param[in,out] local Optional within-segment counts.
     */
    static void CompareRange(const BlockBuffer& input, ByteRange range, std::uint32_t distance, RegionStats& global,
                             RegionStats* local);

    /**
     * @brief Record global pairs and those within the same segment.
     * @param stop Cancellation checked between cache-sized stripes.
     * @return Success or cooperative cancellation.
     */
    Result<void> Execute(std::stop_token stop) const override;

    const BlockBuffer& input_;   ///< Current slot bytes.
    const DistanceBatch& batch_; ///< Compared distances.
    BatchStats& output_;         ///< Partial counts.
};
} // namespace protolens::analysis::message::boundary
