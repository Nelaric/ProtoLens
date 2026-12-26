// Copyright (c) 2026 Nelaric Contributors

/**
 * @file
 * @brief Plan deduplicated batches and independent period analyses.
 */
export module protolens.analysis.message.boundary.fixed.verification;

import std;
import protolens.analysis.message.boundary.rule;
import protolens.analysis.engine;
import protolens.analysis.message.boundary.input;
import protolens.analysis.message.boundary.fixed.period;
import protolens.analysis.message.boundary.fixed.layout;
import protolens.analysis.message.boundary.read_block;
import protolens.analysis.message.boundary.fixed.statistics;
import protolens.analysis.message.boundary.fixed.compare;

export namespace protolens::analysis::message::boundary
{
/// A stable list of candidates plus their nonduplicated neighbors.
using VerificationPlan = std::vector<DistanceBatch>;

/// Batches in a slot can consume the same immutable block concurrently.
struct VerificationSlot
{
    BlockBuffer buffer;              ///< Reusable input bytes.
    std::vector<BatchStats> batches; ///< One writer per batch.
};

/// Storage outlives every window of the second scan.
struct VerificationWorkspace
{
    std::vector<VerificationSlot> slots; ///< Partial results.
    /// Scoring and alignment tasks write distinct members per period.
    std::vector<PeriodResult> periods;
};

/// Construct deterministic verification tasks for fixed periods.
class FixedVerificationPlan final
{
public:
    /**
     * @brief Sort the union of nominees and legal neighboring distances.
     * @param layout Effective search bounds and segment geometry.
     * @param periods Unique candidates in nomination order.
     * @return Batches of at most four distances.
     */
    [[nodiscard]] static VerificationPlan Batches(const FixedLayout& layout, std::span<const std::uint32_t> periods);

    /**
     * @brief Build block readers, disjoint comparisons and final consumers.
     * @param input File shared across the scan.
     * @param layout Fixed block geometry.
     * @param blocks Logical block indices, end exclusive.
     * @param batches Immutable descriptors for every window.
     * @param frequencies Reduced first-pass byte counts.
     * @param[in,out] workspace Slots and candidate results, sized by caller.
     * @pre Each borrowed object survives the join. The last window covers
     * all slots.
     * @return One bounded task graph.
     */
    [[nodiscard]] static TaskPlan Build(const InputFile& input, const FixedLayout& layout, ByteRange blocks,
                                        const VerificationPlan& batches, const FrequencyStats& frequencies,
                                        VerificationWorkspace& workspace);

private:
    /**
     * @brief Allocate masks and counters for a distance batch.
     * @param batch Frozen comparison descriptors.
     * @return Zeroed partial results.
     */
    static BatchStats MakeStats(const DistanceBatch& batch);
};
} // namespace protolens::analysis::message::boundary
